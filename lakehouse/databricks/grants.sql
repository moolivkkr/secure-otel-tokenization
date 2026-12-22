-- Access for the endpoint tenant. UNVERIFIED: written from the documentation, not run in a workspace.
-- Repeat per tenant with its own catalog, credential and groups; never reuse a group across tenants.
--
-- The groups are account-level groups synced from the identity provider; create them there, not here:
--   endpoint-soc-tier1, endpoint-cyber-analyst    people who run queries
--   endpoint-detok-deployer                       holds only the deployment service principal
--
-- EXECUTE only lets a user ask. Which classes a user may reveal is decided by the detokenizer from the
-- tenant's policy.yaml, so both groups get the same grants here.

-- 1. Caller credential: usable only by the function creator. Callers do not need ACCESS on serverless, SQL
--    warehouses and standard access mode. On dedicated access mode they would, so do not use it for detok.
GRANT ACCESS ON SERVICE CREDENTIAL `endpoint-detok-caller` TO `endpoint-detok-deployer`;

-- 2. Deployer: may create the functions. Run create_functions.sql as this principal, so it owns them.
GRANT USE CATALOG ON CATALOG endpoint TO `endpoint-detok-deployer`;
GRANT USE SCHEMA, CREATE FUNCTION ON SCHEMA endpoint.functions TO `endpoint-detok-deployer`;

-- 3. Analysts: query the tables and call the functions. No CREATE FUNCTION or MANAGE on endpoint.functions.
GRANT USE CATALOG ON CATALOG endpoint TO `endpoint-soc-tier1`;
GRANT USE SCHEMA, SELECT ON SCHEMA endpoint.security TO `endpoint-soc-tier1`;
GRANT USE SCHEMA ON SCHEMA endpoint.functions TO `endpoint-soc-tier1`;
GRANT EXECUTE ON FUNCTION endpoint.functions.detok TO `endpoint-soc-tier1`;
GRANT EXECUTE ON FUNCTION endpoint.functions.detok_text TO `endpoint-soc-tier1`;
GRANT EXECUTE ON FUNCTION endpoint.functions.token_index TO `endpoint-soc-tier1`;

GRANT USE CATALOG ON CATALOG endpoint TO `endpoint-cyber-analyst`;
GRANT USE SCHEMA, SELECT ON SCHEMA endpoint.security TO `endpoint-cyber-analyst`;
GRANT USE SCHEMA ON SCHEMA endpoint.functions TO `endpoint-cyber-analyst`;
GRANT EXECUTE ON FUNCTION endpoint.functions.detok TO `endpoint-cyber-analyst`;
GRANT EXECUTE ON FUNCTION endpoint.functions.detok_text TO `endpoint-cyber-analyst`;
GRANT EXECUTE ON FUNCTION endpoint.functions.token_index TO `endpoint-cyber-analyst`;

-- 4. Check. Expect ACCESS for the deployer only. ALL PRIVILEGES and MANAGE must appear for no analyst; also
--    check grants inherited from the catalog and metastore.
SHOW GRANTS ON SERVICE CREDENTIAL `endpoint-detok-caller`;
SHOW GRANTS ON SCHEMA endpoint.functions;
SHOW GRANTS ON FUNCTION endpoint.functions.detok;
