-- Access for one user of the endpoint tenant. UNVERIFIED: written from the documentation, not run in a workspace.
-- Repeat per user and tenant. Sections 1 and 2 are run by the catalog owner, section 3 checks the result.
--
-- The groups are account-level groups synced from the identity provider:
--   endpoint-analysts    everyone who may query the tokenized tables
--
-- Nothing here decides what a user may reveal. The detokenizer does, from the roles in the user's own token.

-- 1. Tables: the same for all analysts. Tokens are safe to read without any right to reveal.
GRANT USE CATALOG ON CATALOG endpoint TO `endpoint-analysts`;
GRANT USE SCHEMA, SELECT ON SCHEMA endpoint.security TO `endpoint-analysts`;

-- 2. One schema per user for the credential. The user creates the secret and so owns it. Nobody else gets
--    anything on this schema: no READ SECRET, no MANAGE, no ALL PRIVILEGES.
CREATE SCHEMA IF NOT EXISTS endpoint.detok_alice COMMENT 'Short-lived detokenizer credential of alice';
GRANT USE SCHEMA, CREATE SECRET ON SCHEMA endpoint.detok_alice TO `alice@example.com`;
--    Only if this user works on a SQL warehouse (create_functions.sql):
GRANT CREATE FUNCTION ON SCHEMA endpoint.detok_alice TO `alice@example.com`;

-- 3. Check. Expect only alice on her schema. Privileges on a catalog or schema are inherited by every secret in
--    it, so READ SECRET, MANAGE and ALL PRIVILEGES on the catalog are as good as every user's credential.
SHOW GRANTS ON SCHEMA endpoint.detok_alice;
SHOW GRANTS ON CATALOG endpoint;

-- Who read a credential. Every row whose reader is not the owner of that schema needs an explanation.
SELECT event_time, user_identity.email, action_name, request_params
FROM system.access.audit
WHERE service_name = 'unityCatalog' AND action_name LIKE '%Secret%' AND event_date >= current_date() - INTERVAL 7 DAYS
ORDER BY event_time DESC;
