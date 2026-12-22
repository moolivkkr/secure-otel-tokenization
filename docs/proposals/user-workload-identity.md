# Proposal: workload identities for users in identity-platform

Status: proposed 2026-12-22, for Kishore Mooli. The detokenizer side is built and tested against a local stand-in for Athenz (`ztslocal`). Nothing in `identity-platform` has been changed, and nothing here has run against a real Athenz.

## Context

- An analyst who reveals tokens must reach the detokenizer as themselves. Until now a service could act for them (`on_behalf_of`), so whoever held that service's credential could name any user.
- Agents already have the right pattern: a long-term device certificate signs an attestation, ZTS issues a short-lived certificate for a new key, and the access token is bound to that certificate. This proposal gives users the same path.
- The contract is `lakehouse/CONTRACTS.md` section 6.3. The principal is `<tenant>.user.<name>`, confirmed by the instance provider `sys.auth.vertix-user`.

### Can a device certificate register as a user today?

**The device provider would confirm it; only the launch policy in ZMS stops it.**

- `Attest` in `identity/attestor/attestor.go` checks that the device belongs to the tenant at the top of the requested domain, that the signed claims match the request, and that the instance id starts with the device id. It does not restrict the domain or the service. For a device of tenant `endpoint` it would confirm domain `endpoint.user`, service `alice`.
- ZTS also needs a launch grant for the provider on `endpoint.user:service.alice`. The tenant provisioner creates none, so ZTS should refuse today. This follows from reading the code; it was not tried against ZTS. One mistaken grant (`authorize-provider.sh vertix-device endpoint.user alice`) would open it.
- **A related path is open today.** The provisioner grants the device provider launch on `<tenant>:service.analyst` and makes that service a member of `cyber-analyst` (`managedObjects` in `identity/cmd/tenant-provisioner/zms.go`). Any device of the tenant can therefore become `<tenant>.analyst` and hold the role that reveals.

### What the detokenizer does about it

It does not depend on the launch policy. On every request:

- a principal in `<tenant>.user` must have been confirmed by `sys.auth.vertix-user`, and that provider may confirm nothing else; otherwise 401;
- certificate and token must name the same principal, and the token must be for the tenant's own domain;
- a user can never fetch or register keys, and a service can never reveal or search, whatever roles the token carries;
- `<tenant>.analyst` can no longer reveal unless the operator lists it in `-analyst-services` (empty by default).

## Decision

Add the provider below. The reference implementation is `services/detokenizer/internal/ztslocal/userprovider.go`; its attack tests are in `ztslocal_test.go` beside it.

### Rules of `sys.auth.vertix-user`

All must hold. Anything else is refused, with a reason code only.

| # | Rule |
|---|---|
| 1 | The attestation is a compact JWS with an allowed algorithm, signed by the key of the certificate in its `x5c` header. |
| 2 | That certificate chains to the CA of the tenant in the requested domain, is within its validity, has `clientAuth`, and is not a CA. |
| 3 | It has exactly one URI SAN, `spiffe://<tenant>.<base-domain>/user/<name>`, with `<name>` matching `^[a-z0-9][a-z0-9_-]{0,62}$`. A device certificate fails here. |
| 4 | The requested domain is exactly `<tenant>.user` and the service is exactly `<name>`. |
| 5 | The instance id is `<name>-` and 16 lower-case hex digits. No hyphen is allowed in the suffix, or user `a` could own an instance id of user `a-b`. |
| 6 | The claims `aud`, `domain`, `service` and `instance_id` equal this provider and the request. `aud` keeps device and user attestations apart. |
| 7 | `iat` is fresh and `jti` is used once, with the same limits and shared store as for devices. The `jti` is consumed last. |
| 8 | `csr_pk` is the thumbprint of the CSR's key. This is always required. |
| 9 | The CSR has no DNS name, host name, IP address or email. Its SPIFFE ID is exactly that of `<tenant>.user.<name>`. |
| 10 | The long-term certificate is not revoked. If that cannot be checked, refuse. |
| 11 | The issued certificate lives at most 60 minutes by default, and never longer than the long-term certificate. |
| 12 | A refresh repeats every check. The current short-lived certificate alone is not enough. |

### Where it goes in identity-platform

| Place | Change |
|---|---|
| `identity/attestor/user` (new) | The provider, from the reference. Reuse `CheckFreshness` and `ConsumeJTI` of the device attestor. Add revocation (rule 10), which the reference lacks. |
| `identity/attestor/attestor.go` | Refuse the domain `<tenant>.user` in the device provider, so that the launch policy is no longer the only guard. Check the docker, k8s, cloud and tpm providers for the same gap. |
| `identity/attestor/instance` `CheckCSR` | It checks only the trust domain of the CSR's SPIFFE ID, not the path. Compare the whole ID, for every provider. |
| `identity/principal/assurance.go` | Add `UserAttestationProvider`; `ProviderKind` gives `KindUser`; choose its `ProviderAssurance`. |
| `identity/registry/kind.go` | Add `KindUser` to `ownProviderKinds[ProviderAthenz]`. **Same change as the line above**: with only one of the two, every user is denied. |
| `identity/cmd/instance-provider` | Register the provider. Set `certExpiryTime` per request to the smaller of 60 minutes and the time left on the long-term certificate. Today it comes from configuration only and the attested `NotAfter` is unused. |
| `identity/cmd/tenant-provisioner/zms.go` | Create the subdomain `<tenant>.user`, one service per user, and a launch grant there for `sys.auth.vertix-user` only. |
| `athenz/scripts` | Add `vertix-user` to `register-attestation-providers.sh` and `authorize-provider.sh`. The latter should refuse any other provider for a `.user` domain. |
| Certificate issuance | A profile for long-term user certificates: only the URI SAN of rule 3, `clientAuth`, key in hardware where possible, issued after the user has signed in through SSO. |

Athenz setup per tenant:

- The roles stay in the tenant domain (`soc-tier1`, `cyber-analyst`, ...), with members `<tenant>.user.<name>`. The detokenizer ignores roles of the subdomain, whose administrators may be other people.
- Only the provisioner administers `<tenant>.user`. Whoever can add a launch grant there can create users.
- Remove `<tenant>.analyst` from `cyber-analyst`, with its device launch grant, once analysts use their own identity.
- Removing a user means removing the service, the role memberships and the long-term certificate. Credentials already issued work until they expire.

In this repository, once the platform knows the provider: remove `useridentity.Provider` from `DeviceAttestedProviders` in `newAthenzAuth`. It is there because the library refuses unknown providers, and it gives users the kind "workload". The detokenizer's own check does not use the kind and works before and after.

## Alternatives considered

| Option | Why not |
|---|---|
| A service acts for the user (`on_behalf_of`) | The service can name anyone, so its credential is worth every user's. It stays available behind `-allow-delegation`, off by default. |
| The SSO token straight to the detokenizer | A bearer token that Spark tasks would carry; whoever copies it can use it. It would also be a second kind of authentication beside the agents'. |
| Allow users in the device provider | One provider would then confirm both kinds, and one mistake would turn a device into a user. |
| Give Spark the long-term certificate | It would sit on every executor and be valid for months. |

## Abuse cases

"Tested" means an automated test in `services/detokenizer`, against the stand-in or the detokenizer.

| Attack | What stops it | State |
|---|---|---|
| User asks for another user's service or instance id | Rules 4, 5 | Tested |
| Same user name, certificate of another tenant | Rule 2 | Tested |
| Device certificate at the user provider, and the reverse | Rules 3, 6; device provider's own certificate check | Tested |
| Device provider confirms a user's name (wrong launch grant) | Detokenizer: provider and domain must agree | Tested |
| Captured attestation, with the attacker's key or sent again | Rules 8, 7 | Tested |
| Extra names in the CSR (another user, an agent, a host) | Rule 9 | Tested |
| Stolen token without the key, or with another certificate | Certificate-bound token | Tested |
| Expired long-term certificate, short-lived certificate or token | Rule 2; verifier | Tested |
| Role requested but not held | ZTS issues only held roles; `user-login` fails if one is missing | Tested |
| User acts as an agent, or an agent as a user, with extra roles | Detokenizer decides by principal and provider | Tested |
| Stolen credential directory (certificate, key and token together) | **Not prevented**: usable until it expires. Limited by the short life, the volume cap per user and the audit log | Accepted |
| Stolen long-term key | Revocation (rule 10); hardware keys | **Not built** |
| Spark administrator reads a user's credential from a task | **Not prevented**: the cluster is trusted with the user's rights for that hour | Accepted |

## Open questions

1. Who issues long-term user certificates, and after which sign-in?
2. Should high-value roles such as `payments-investigator` have a shorter life than 60 minutes, or require a hardware key?
3. Does real ZTS accept user names with `_` and services in a subdomain created this way? Verify on the dev environment.
