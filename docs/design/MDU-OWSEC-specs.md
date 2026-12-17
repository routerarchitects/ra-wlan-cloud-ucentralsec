# Mango Cloud MDU — OWSEC Technical Specification

**Version:** 0.4  |  **Status:** Draft for engineering review  
**Target repository:** `routerarchitects/ra-wlan-cloud-ucentralsec` (`owsec`)  
**Requirements baseline:** [MDU-OWSEC-Requirements.md](./MDU-OWSEC-Requirements.md) (v0.1, PR `#36`, commit `d65147c`)  
**Design baseline:** Mango Cloud MDU – Subscriber Lifecycle and Network Activation Design Specification v0.2 (27 November 2026)  
**Cross-service PR references:** See **Cross-service reference PRs** (§1)

---

## Guiding Principle

Integrate Mango Cloud MDU into `owsec` with the **smallest possible, non-invasive change** to legacy code. In the MDU core happy path, `POST /api/v1/signup` returns the subscriber `id` synchronously and `RESTAPI_action_links::CompleteSubVerification()` flips `waitingForEmailCheck = false`, `changePassword = false`, `validated = true` and notifies `owprov` via `PUT /api/v1/subscriber?operation=emailVerified` in ~99% of runs. Consequently, this release modifies **only** `POST /api/v1/signup` (`RESTAPI_routers.cpp`, `RESTAPI_signup_handler.h/.cpp`) plus minimum signup-link validation and write-result checks in `RESTAPI_action_links.cpp`, leaving multi-table DB transactions, reconciliation paths, token validation, and remaining auth subsystems untouched (`§5`) and tracked in follow-up issues (`§4`).

---

## 1. Purpose and scope

Reuse `owsec` as the sole identity and authentication authority for Residential and MDU subscribers, with implementation changes in this release strictly scoped to:
1. **Internal-only `POST /api/v1/signup` (`MDU-SEC-01`):** Remove `RESTAPI_signup_handler` from `RESTAPI_ExtRouter` (`:16001`), set `AlwaysAuthorize = true`, and require internal microservice authentication (`Internal_ && X-INTERNAL-NAME` + valid `X-API-KEY`) on `:17001`.
2. **Email normalization & workflow-bound idempotency (`MDU-SEC-01`, `MDU-SEC-03`, `AC-SEC-08`):** Trim/lowercase `email` before validation/lookup/creation, prevent duplicate identities, enforce `(email, owner, operatorName:signupUUID)` correlation for idempotent retries (without spamming emails on `resend=false`), and reject conflicting workflows.
3. **Minimum signup-link validation (`MDU-SEC-02`, `AC-SEC-05`):** Bind `GET` and `POST /api/v1/actionLink` dispatch to the expected `Link.action` and `userAction`, reject expired/completed/canceled links, require a pending `SUBSCRIBER` (`waitingForEmailCheck == true`, `!suspended && !blackListed`), and check DB write return values before firing `PUT owprov/api/v1/subscriber?operation=emailVerified`.

**Deferred / Out of scope in this release:**
- **Deferred follow-up issues (`§4`):** Atomic multi-table `CompleteSubVerification()` transaction, sibling `SUB_SIGNUP` link row cleanup/`SentAction()` hardening, & `passwordConfigured`/`signupCompleted` flags (`FU-01`), `?bySignupUUID=true` REST reconciliation lookup (`FU-02`), `validateSubToken`/`RefreshSubToken` expiry/account-state/role hardening (`FU-03`), and `GET /api/v1/subuser`/`subusers` ACL checks (`FU-04`).
- **Out-of-scope legacy / architecture (`§5`):** No transactional outbox or Kafka identity lifecycle event emission (`L-07`), no `Users`/`Subscribers` schema changes, no MDU-specific token types or JWT migration (`L-01`), no password hashing/policy changes (`L-02`), no email template/HTML changes (`L-03`), and no MDU occupancy/VLAN/PPSK/Billing ownership (`L-06`).

| Requirement / AC | Status | Coverage |
| :--- | :--- | :--- |
| `MDU-SEC-01`, `AC-SEC-08` | **In scope** | Internal-only `POST /api/v1/signup`, email normalization, stable UUID, idempotent same-workflow recovery vs. conflict rejection, allowlisted response (§3). |
| `MDU-SEC-04`, `AC-SEC-01`, `AC-SEC-07` | **Existing (Legacy)** | Existing `/api/v1/suboauth2` login/refresh/MFA/recovery/logout contract preserved untouched; opaque token validation via `GET :17001/api/v1/validateSubToken` works across `OWSUB`, `OWPROV`, and `MDU` (`A-01`). |
| `MDU-SEC-02`, `AC-SEC-05` | **Partial (`In scope` + `FU-01`)** | Minimum `RESTAPI_action_links.cpp` link-type, `completed`/`canceled`, pending-subscriber, `GET` dispatch, and write-result checks implemented now (§3.2 item 4); atomic multi-table DB transaction, sibling-link row cancellation, and `passwordConfigured`/`signupCompleted` booleans deferred to `FU-01` (`§4`). |
| `MDU-SEC-03`, `AC-SEC-12`, `AC-SEC-13` | **Partial (`In scope` + `FU-02`/`FU-04`)** | Workflow-bound signup idempotency & conflict rejection implemented now (§3); `?bySignupUUID=true` reconciliation lookup and `subuser`/`subusers` ACLs deferred to follow-up because the happy path succeeds via `CompleteSubVerification()` → `PUT owprov` (§4). |
| `MDU-SEC-05`, `AC-SEC-02`, `AC-SEC-04` | **Existing + Deferred (`FU-03`)** | Existing `validateSubToken` exposes `userInfo.id` and `userRole` to `OWSUB`/`OWPROV`/`MDU` (`A-01`); server-side `IsValidSubToken` expiry/state/role enforcement & `:17001`-only restriction deferred to follow-up (callers check `tokenInfo` expiry and `userInfo` state per `A-03`). |
| `MDU-SEC-06`, `MDU-SEC-07`, `AC-SEC-03`, `AC-SEC-06` | **Out of scope (Legacy)** | Existing `suboauth2`, `oauth2`, `MFAServer`, rate limiting, and logging behavior preserved untouched (`L-01`). |
| `MDU-SEC-08`, `MDU-SEC-09` (lifecycle events), `AC-SEC-09`–`AC-SEC-11` | **Out of scope (`L-07`)** | No transactional outbox or Kafka identity lifecycle events in `owsec`. |

### Cross-service reference PRs

| Service / Repo | PR Reference | Status | Relevance to OWSEC |
| :--- | :--- | :--- | :--- |
| **OWSEC** (`ra-wlan-cloud-ucentralsec`) | [`routerarchitects/ra-wlan-cloud-ucentralsec#36`](https://github.com/routerarchitects/ra-wlan-cloud-ucentralsec/pull/36) | Merged | Baseline [MDU-OWSEC-Requirements.md](./MDU-OWSEC-Requirements.md) (`MDU-SEC-01`–`09`, `AC-SEC-01`–`13`). |
| **OWPROV** (`ra-wlan-cloud-owprov`) | [`routerarchitects/ra-wlan-cloud-owprov#144`](https://github.com/routerarchitects/ra-wlan-cloud-owprov/pull/144) | Merged | Adds `docs/MDU-OWPROV-Requirements.md` (`MDU-PROV-05`–`07`, `17`). Calls `POST /api/v1/signup`, receives `PUT /api/v1/subscriber?operation=emailVerified` from OWSEC, and validates subscriber tokens via `/api/v1/validateSubToken`. |
| **OWSUB / User Portal** (`ra-wlan-cloud-userportal`) | [`routerarchitects/ra-wlan-cloud-userportal#91`](https://github.com/routerarchitects/ra-wlan-cloud-userportal/pull/91) | Merged | Adds `docs/MDU-OWSUB-Requirements.md` (`MDU-SUB-04`–`06`, `13`). Proxies `/api/v1/oauth2` to OWSEC `/api/v1/suboauth2`, validates subscriber tokens via `/api/v1/validateSubToken`, and forwards the original `Authorization: Bearer` token to OWPROV and MDU alongside service auth. |
| **MDU Service** (`mango-mdu-service`) | [`routerarchitects/mango-mdu-service#40`](https://github.com/routerarchitects/mango-mdu-service/pull/40) | Merged | Adds `docs/MDU-Service-Requirements.md` (`MDU-MDU-04`–`08`). Persists `signupUUID` before signup, completes signup via OWPROV `emailVerified` transition, and validates forwarded subscriber tokens via `/api/v1/validateSubToken`. |
| **RADIUSDesk** (`rdcore`) | [`routerarchitects/rdcore#6`](https://github.com/routerarchitects/rdcore/pull/6) | Merged | Adds `docs/MDU-RADIUS-Requirements.md` and PPSK changes. No direct OWSEC dependency. |
| **Billing Service** (`mango-billing-service`) | [`routerarchitects/mango-billing-service#75`](https://github.com/routerarchitects/mango-billing-service/pull/75) | External / Private | Billing linkage uses `userId` (`tenant_id`) and `owner` (`parent_tenant_id`); no direct OWSEC dependency. |
| **OWGW Upstream Draft** (`wlan-cloud-ucentralgw`) | [`Telecominfraproject/wlan-cloud-ucentralgw#444`](https://github.com/Telecominfraproject/wlan-cloud-ucentralgw/pull/444) | Closed (unmerged upstream) | Early upstream OWGW requirements draft; superseded locally by `MDU-OWGW-Requirements.md` and `MDU-OWGW-specs.md`. No direct OWSEC impact. |

---

## 2. Verified codebase baseline and assumptions

### Confirmed gaps in `POST /api/v1/signup` (addressed in this release)

1. **Public unauthenticated exposure (`src/RESTAPI/RESTAPI_routers.cpp`, `src/RESTAPI/RESTAPI_signup_handler.h`):**
   - `RESTAPI_signup_handler` is mounted on **both** `RESTAPI_ExtRouter` (`:16001`, line 46) and `RESTAPI_IntRouter` (`:17001`, line 64), and `RESTAPI_signup_handler.h:19` sets `AlwaysAuthorize = false`.
   - Any external attacker can call `:16001/api/v1/signup` to squat on a resident's email (`signingUp = "fake:fake"`), bypass MDU/OWPROV checks, trigger email spam, or enumerate pending/verified subscriber records.
2. **Email case sensitivity, workflow mismatch & duplicate `ActionLink` spam (`src/RESTAPI/RESTAPI_signup_handler.cpp`):**
   - `DoPost()` does not trim or lowercase `UserName` before `ValidEMailAddress()`, `GetUserByEmail()`, or `CreateRecord()`. Mixed-case emails stored in `Subscribers` fail login (`AuthorizeSub()` lowercases `userId`) and fail lowercase `?byEmail=true` lookups.
   - When `ExistingUser` is true and `waitingForEmailCheck == true`, legacy `DoPost()` ignores `signupUUID`/`owner`/`operatorName` mismatches (letting an unrelated workflow hijack/reuse the pending record) and unconditionally creates a new `ActionLink` + email even when `resend == false`.
   - `Subscribers.email` uses a non-unique index (`orm_users.cpp:85`), so concurrent requests without a serialized transaction can insert duplicate rows.

### Confirmed existing capabilities & deferred gaps (untouched in this release)

- **Happy-path verification & OWPROV callback (`src/RESTAPI/RESTAPI_action_links.cpp`):** `CompleteSubVerification()` (`:213-318`) sets the subscriber password (`SetSubPassword()`), flips `waitingForEmailCheck = false`, `changePassword = false`, `validated = true`, marks the `ActionLink` complete, and calls `OpenAPIRequestPut(uSERVICE_PROVISIONING, "/api/v1/subscriber", {{"signupUUID", ...}, {"operation", "emailVerified"}}, ...)`. However, legacy `CompleteSubVerification()` omits `Link.action == SUB_SIGNUP`, `!Link.userAction`, `Link.completed == 0`, `Link.canceled == 0`, `userRole == SUBSCRIBER`, and `waitingForEmailCheck == true` checks, ignores `UpdateUserInfo()`/`CompleteAction()` return values, and `DoGet()` / `DoEmailVerification()` (`:22-49`, `:320-359`) do not bind `action=` to `Link.action` (allowing `GET ?action=email_verification` on a `SUB_SIGNUP` link to bypass password setup). Minimum validation and write-result checks are added in §3.2 item 4; atomic multi-table DB transactions, sibling-link row cleanup, and `passwordConfigured`/`signupCompleted` booleans remain deferred to `FU-01`.
- **Token validation (`AuthService.cpp`, `AuthClient.cpp`):** `GET :17001/api/v1/validateSubToken?token=...` returns `tokenInfo` and `userInfo` (`userInfo.id`, `userRole`). C++ `AuthClient` (`owprov`, `owsub`) already checks `IsTokenExpired(UInfo.webtoken)` locally; server-side expiry/account-state/role hardening in `IsValidSubToken()` and `:17001`-only restriction are deferred to `FU-03` (see `A-03`).

### Assumptions & cross-service resolutions

| ID | Assumption / Resolution | Impact & Verification | Owner |
| :--- | :--- | :--- | :--- |
| **A-01** | **Opaque subscriber token compatibility across `OWSUB`, `OWPROV`, and `MDU`:** OWSEC subscriber access tokens are opaque HMAC-SHA256 tokens stored in `SubTokens`, not audience-scoped JWTs. `GET https://<owsec>:17001/api/v1/validateSubToken?token=<token>` accepts any registered internal microservice (`X-INTERNAL-NAME` + `X-API-KEY`), enabling `OWSUB`, `OWPROV`, and `MDU` to validate the original forwarded subscriber token directly without inventing an MDU-specific token. | Resolves the shared open item in `MDU-OWPROV-Requirements.md` §7, `MDU-OWSUB-Requirements.md` §7, and `MDU-Service-Requirements.md` §7. | OWSEC, OWPROV, OWSUB, MDU (§7) |
| **A-02** | **Internal signup callers:** Any authenticated internal microservice (`X-INTERNAL-NAME` + valid `X-API-KEY`, including `owprov` and `mdu`) may call `POST :17001/api/v1/signup`. | Preserves OWPROV `RESTAPI_subscriber_handler` while allowing direct internal MDU signup calls if needed. | OWSEC, OWPROV, MDU (§7) |
| **A-03** | **Happy-path callback & caller-side token checks during deferral (`FU-01`–`FU-04`):** In the MDU happy path, `CompleteSubVerification()`'s `PUT /api/v1/subscriber?operation=emailVerified` succeeds (~99% of runs), so `FU-01`–`FU-04` are deferred. Until `FU-03` lands, any non-`AuthClient` caller of `GET :17001/api/v1/validateSubToken` (e.g., `mango-mdu-service`) MUST validate `tokenInfo.created + tokenInfo.expires_in > now`, `userInfo.userRole == "subscriber"`, `userInfo.validated == true`, `!userInfo.waitingForEmailCheck`, `!userInfo.changePassword`, `!userInfo.suspended`, and `!userInfo.blackListed`. | Prevents expired or inactive subscriber tokens from being accepted by MDU before `FU-03` is implemented. | MDU, OWSEC (§7) |

---

## 3. In-scope changes (`POST /api/v1/signup`, `/api/v1/actionLink` — `MDU-SEC-01`, `MDU-SEC-02`, `MDU-SEC-03`)

### 3.1 Real-world happy path & failure modes prevented
- **Happy path:** Alice (`alice@example.com`, Apt 4B at `sunrise`) registers via `OWSUB` → `MDU` → `OWPROV` (`signupUUID = sig-100`). `OWPROV` (or `MDU`) calls `POST https://<owsec>:17001/api/v1/signup?email=alice@example.com&signupUUID=sig-100&owner=<op-uuid>&operatorName=sunrise` with `X-INTERNAL-NAME` + `X-API-KEY`. OWSEC normalizes `alice@example.com`, creates `NewSub` with permanent UUID `id` (`signingUp = "sunrise:sig-100"`), creates the `SUB_SIGNUP` `ActionLink`, and returns `200 OK` with `UserInfo` (`id`). Alice clicks her email verification link, sets her password (`CompleteSubVerification()`), and OWSEC notifies `owprov` via `PUT /api/v1/subscriber?signupUUID=sig-100&operation=emailVerified`.
- **What breaks without §3.2 changes:** Public `:16001/api/v1/signup` lets attackers squat on Alice's email (`signingUp = "fake:fake"`) locking her out of MDU Wi-Fi; mixed-case emails fail login; lost `POST /api/v1/signup` responses cannot be recovered cleanly after verification; and conflicting workflows can reuse/corrupt pending accounts.

### 3.2 Exact code changes in `ra-wlan-cloud-ucentralsec`

1. **`src/RESTAPI/RESTAPI_routers.cpp`:**
   - Remove `RESTAPI_signup_handler` from `RESTAPI_ExtRouter` (line 46). Keep it registered only in `RESTAPI_IntRouter` (line 64, `:17001`).
2. **`src/RESTAPI/RESTAPI_signup_handler.h`:**
   - Change `AlwaysAuthorize` constructor argument from `false` to `true` (line 19: `Server, TransactionId, Internal, true, true`) so `RESTAPIHandler::handleRequest()` enforces `IsAuthorized()`.
3. **`src/RESTAPI/RESTAPI_signup_handler.cpp` (`DoPost()`):**
   - **Internal microservice auth guard:**
     ```cpp
     if (!Internal_ || !Request->has("X-INTERNAL-NAME")) {
         return UnAuthorized(RESTAPI::Errors::ACCESS_DENIED);
     }
     ```
     *(Allows `owprov`, `mdu`, or any authenticated internal microservice carrying valid `X-INTERNAL-NAME` + `X-API-KEY`; blocks Bearer-token-only requests.)*
   - **Normalize & validate parameters:**
     ```cpp
     Poco::trimInPlace(UserName);
     Poco::toLowerInPlace(UserName);
     Poco::trimInPlace(signupUUID);
     Poco::trimInPlace(owner);
     Poco::trimInPlace(operatorName);
     ```
     Reject empty parameters or `operatorName.find(':') != std::string::npos` with `400 MissingOrInvalidParameters`; validate email with `Utils::ValidEMailAddress(UserName)`.
   - **Workflow correlation & idempotency inside a DB transaction (`Poco::Data::Session`):**
     Compute `ExpectedSigningUp = operatorName + ":" + signupUUID`:
     - **Case 1 — Email does not exist in `Subscribers`:** Also check that no existing `Subscribers` row already uses `signingUp == ExpectedSigningUp` for a different email (reject conflicting `signupUUID` reuse with `400 MissingOrInvalidParameters`). Create `NewSub` (`id = MicroServiceCreateUUID()`, `email = UserName`, `signingUp = ExpectedSigningUp`, `waitingForEmailCheck = true`, `validated = false`, `changePassword = true`, `userRole = SUBSCRIBER`, `owner = owner`), create `ActionLink` (`SUB_SIGNUP`, 1-hour expiry), commit, and return `200 OK` with `BuildSafeSignupResponse(NewSub)`.
     - **Case 2 — Email exists AND matches original workflow (`Existing.signingUp == ExpectedSigningUp && Existing.owner == owner`):**
       - If `Existing.waitingForEmailCheck == true`:
         - If `resend == false`: **idempotent recovery** — return `200 OK` with `BuildSafeSignupResponse(Existing)` **without** creating a new `ActionLink` or triggering another email.
         - If `resend == true`: create a new `SUB_SIGNUP` `ActionLink` and return `200 OK` with `BuildSafeSignupResponse(Existing)`.
       - If `Existing.waitingForEmailCheck == false`:
         - If `resend == false`: **lost-response recovery after verification** — return `200 OK` with `BuildSafeSignupResponse(Existing)` (`id`) without creating a duplicate identity or resetting account state.
         - If `resend == true`: return `400 SignupAlreadySigned`.
     - **Case 3 — Email exists AND does NOT match original workflow (`Existing.signingUp != ExpectedSigningUp || Existing.owner != owner`):**
       - **Reject** with `400 UserAlreadyExists` (or `SignupAlreadySigned` if already verified). Never overwrite `signingUp` or `owner`, never create an `ActionLink`, and never return the unrelated user's `UserInfo`.
   - **Allowlisted safe signup response (`BuildSafeSignupResponse`):**
     - Do **not** rely on `RESTAPI_db_helpers.h::Sanitize()` in `DoPost()`, as `Sanitize()` only clears `currentPassword`, `lastPasswords`, and `oauthType`, leaving `userTypeProprietaryInfo` (`authenticatorSecret`, `mobiles`, `mfa`), `oauthUserInfo`, `notes`, `validationEmail`, `validationURI`, and `currentLoginURI` populated if present on verified/updated records.
     - Instead, construct a fresh default-initialized `SecurityObjects::UserInfo SafeSub;` in `RESTAPI_signup_handler.cpp` and copy **only** allowlisted identity/lifecycle fields (`id`, `name`, `email`, `validated`, `validationDate`, `creationDate`, `changePassword`, `waitingForEmailCheck`, `owner`, `suspended`, `blackListed`, `userRole`, `modified`, `signingUp`) before calling `SafeSub.to_json(Answer)` across every `200 OK` branch (Case 1 and Case 2). This keeps the `UserInfo` JSON schema backward-compatible for `owprov` (`UI.id`), `mdu`, and Residential callers while ensuring all credentials, MFA secrets/phones, OAuth fields, notes, URIs, and any future `UserInfo` fields remain empty/default without modifying global `Sanitize()` or `SubDB`.
4. **`src/RESTAPI/RESTAPI_action_links.cpp` (`DoGet()`, `DoNewSubVerification()`, `DoEmailVerification()`, `RequestResetPassword()`, `CompleteSubVerification()` — minimum `FU-01` hardening):**
   - **Strict `GET /api/v1/actionLink` dispatch binding:** Before rendering any HTML form or mutating state in `DoGet()` / helper methods, reject (`DoReturnA404()`) if `Link.completed != 0`, `Link.canceled != 0`, or `now > Link.expires` (calling `CancelAction(Link.id)` on expiry), and enforce exact `action=` ↔ `(Link.action, Link.userAction)` pairing:
     - `signup_verification` (`DoNewSubVerification`) → requires `Link.action == SecurityObjects::LinkActions::SUB_SIGNUP && !Link.userAction`, and verifies `SubDB().GetUserById(Link.userId, UInfo)` succeeds with `UInfo.userRole == SecurityObjects::SUBSCRIBER`, `UInfo.waitingForEmailCheck == true`, and `!UInfo.blackListed && !UInfo.suspended`.
     - `email_verification` (`DoEmailVerification`) → requires `(Link.action == SecurityObjects::LinkActions::VERIFY_EMAIL && Link.userAction) || (Link.action == SecurityObjects::LinkActions::SUB_VERIFY_EMAIL && !Link.userAction)`.
     - `sub_email_verification` (`DoEmailVerification`) → requires `Link.action == SecurityObjects::LinkActions::SUB_VERIFY_EMAIL && !Link.userAction`.
     - `password_reset` (`RequestResetPassword`) → requires `Link.action == SecurityObjects::LinkActions::FORGOT_PASSWORD && Link.userAction`.
     - `sub_password_reset` (`RequestResetPassword`) → requires `Link.action == SecurityObjects::LinkActions::SUB_FORGOT_PASSWORD && !Link.userAction`.
     - In `DoEmailVerification()`, also check `UpdateUserInfo()` and `CompleteAction()` return values before returning success HTML.
   - **Strict `CompleteSubVerification()` (`POST ?action=signup_completion`) link & target checks:**
     - Validate `Link.action == SecurityObjects::LinkActions::SUB_SIGNUP`, `!Link.userAction`, `Link.completed == 0`, `Link.canceled == 0`, and `now <= Link.expires` (canceling expired links and returning `DoReturnA404()`).
     - Validate `SubDB().GetUserById(Link.userId, UInfo)` succeeds, `UInfo.userRole == SecurityObjects::SUBSCRIBER`, `UInfo.waitingForEmailCheck == true` (which also sequentially rejects older `resend=true` links after signup completes), and `!UInfo.blackListed && !UInfo.suspended`.
     - Validate passwords (`Password1 == Password2`, `ValidateSubPassword()`, `SetSubPassword()`) before any DB write.
   - **Check DB write results before sending completion notifications:**
     - Persist `SubDB().UpdateUserInfo(UInfo.email, Link.userId, UInfo)` and `ActionLinksDB().CompleteAction(Id)`, verifying **both** return `true`. If either write fails, return `sub_signup_verification_error.html` and do **not** call `OpenAPIRequestPut` (`emailVerified` to `owprov`) or `sub_signup_verification_success.html`.
     - *(Note: Multi-table atomic DB transactions across `Subscribers` + `Actions` for concurrent double-POST races, sibling `SUB_SIGNUP` row invalidation in `Actions`, and `SentAction()` targeted-column updates remain deferred to `FU-01`.)*

---

## 4. Deferred follow-up items (not in this release)

The items below are **intentionally excluded** from this initial MDU integration to keep `owsec` legacy code untouched and avoid invasive ORM/auth refactoring outside `RESTAPI_signup_handler` and `RESTAPI_action_links.cpp`. Each is tracked for follow-up hardening:

| Follow-Up ID | Deferred Change | Reason Deferred (Why Not Blocking Core Happy Path) | Target Files |
| :--- | :--- | :--- | :--- |
| **FU-01** *(was #3)* | Atomic multi-table DB transaction in `CompleteSubVerification()` (preventing concurrent double-POST TOCTOU races and partial-write split-brain), sibling `SUB_SIGNUP` link invalidation in `Actions` + `SentAction()` targeted-column update, and derived `passwordConfigured` + `signupCompleted` JSON booleans (`MDU-SEC-02`, `AC-SEC-05`). | Minimum `RESTAPI_action_links.cpp` link-type, `completed == 0`/`canceled == 0`, `SUBSCRIBER`/`waitingForEmailCheck == true`, `GET` dispatch binding, and write-result checks are implemented in §3.2 item 4 (sequentially blocking replayed, wrong-action, and stale `resend` links); cross-table ORM transaction refactoring and schema additions are deferred to avoid invasive ORM changes in this release. | `src/RESTAPI/RESTAPI_action_links.cpp`, `src/storage/orm_actionLinks.h/.cpp`, `src/RESTObjects/RESTAPI_SecurityObjects.h/.cpp`, `src/storage/orm_users.cpp` |
| **FU-02** *(was #4)* | Add `GetUserBySignupUUID()` + `Subscribers(signingUp)` index and expose `GET :17001/api/v1/subuser/{signupUUID}?bySignupUUID=true` for lost-callback / lost-response reconciliation (`MDU-SEC-03`, `AC-SEC-12`, `AC-SEC-13`). | Legacy reconciler enhancement only needed when `POST /api/v1/signup` responses or `PUT owprov` `emailVerified` callbacks are dropped; not invoked in the normal happy path. | `src/storage/orm_users.h/.cpp`, `src/RESTAPI/RESTAPI_subuser_handler.cpp` |
| **FU-03** *(was #5)* | Move `validateSubToken`/`validateToken` off `:16001` onto `:17001` only; make `IsValidSubToken()`, `IsValidToken()`, `RefreshSubToken()`, `RefreshUserToken()`, and `AuthorizeSub()` reject expired, revoked, `suspended`, `blackListed`, unverified, incomplete, and wrong-role tokens; call `Sanitize()` (and strip `authenticatorSecret`) in `validateSubToken` (`MDU-SEC-05`, `AC-SEC-02`, `AC-SEC-04`). | Existing `AuthClient` (`owprov`/`owsub`) already checks token expiry locally, and MDU Service can enforce `tokenInfo` expiry and `userInfo` state flags on `validateSubToken` responses (`A-03`) without modifying legacy `AuthService.cpp`. | `src/AuthService.cpp`, `src/RESTAPI/RESTAPI_validate_sub_token_handler.cpp`, `src/RESTAPI/RESTAPI_validate_token_handler.cpp`, `src/RESTAPI/RESTAPI_routers.cpp`, `src/RESTAPI/RESTAPI_db_helpers.h` |
| **FU-04** *(was #6)* | Add `Internal_ && X-INTERNAL-NAME` / `ACLProcessor` / `ROOT`/`ADMIN`/`PARTNER` / self-read checks to `RESTAPI_subuser_handler::DoGet()` and `RESTAPI_subusers_handler::DoGet()`, preserving `owprov`'s forwarded-token `SDK::Sec::Subscriber::Get` calls (`MDU-SEC-03`). | `GET /api/v1/subuser` and `/api/v1/subusers` are not called during the core MDU signup or subscriber login happy path. | `src/RESTAPI/RESTAPI_subuser_handler.cpp`, `src/RESTAPI/RESTAPI_subusers_handler.cpp` |

---

## 5. Out-of-scope legacy OWSEC behavior (unchanged)

| ID | Legacy Area (Out of Scope) | Existing Behavior Preserved Untouched |
| :--- | :--- | :--- |
| **L-01** | Token cryptography, lifetimes & validation | HMAC-SHA256 opaque session tokens, `suboauth2`/`oauth2` handlers, `validateSubToken`/`validateToken`, `AuthService`, and `MFAServer` preserved untouched (`FU-03`). |
| **L-02** | Password hashing & regex policies | Salted SHA-256 hashing (`ComputeNewPasswordHash`, `ValidateSubPasswordHash`), `HowManyOldPassword_`, and regex policies unchanged. |
| **L-03** | Email templates & HTML action forms | `SMTPMailerService`, `SMSSender`, `ActionLinkManager`, `templates/*`, and `wwwassets/*.html` unchanged. |
| **L-04** | Action links & `emailVerified` callback | `ActionLink` schema, templates, and `CompleteSubVerification()` → `OpenAPIRequestPut` (`emailVerified`) callback preserved; minimum validation and write-result gating added in `RESTAPI_action_links.cpp` (§3.2 item 4), with atomic DB transactions deferred (`FU-01`). |
| **L-05** | User/Subuser CRUD, RBAC & subsystems | `RESTAPI_subuser_handler`, `RESTAPI_subusers_handler`, `RESTAPI_user_handler`, `RESTAPI_users_handler`, `ACLProcessor`, `orm_users`, `KafkaTopics::SERVICE_EVENTS`, and `SecretStore` preserved untouched (`FU-02`, `FU-04`). |
| **L-06** | MDU/Occupancy/Billing ownership | Zero MDU occupancy, `accessGeneration`, VLAN, PPSK, or Billing state in `owsec`. |
| **L-07** | Transactional outbox & Kafka identity lifecycle events | No outbox table, `lifecycleVersion` column, or `identity_lifecycle` Kafka event publisher in `owsec` (`MDU-SEC-08`, `MDU-SEC-09` event publishing, `AC-SEC-09`–`AC-SEC-11`). |

---

## 6. Verification matrix (`T-01`–`T-07`)

| Test | Maps To | Scenario & Expected Result |
| :--- | :--- | :--- |
| **T-01** | `MDU-SEC-01` | `POST https://<owsec>:16001/api/v1/signup?...` (unauthenticated or with user Bearer token) is rejected (`403`/`404`) — no `Subscribers` row, no `ActionLink`, no email. |
| **T-02** | `MDU-SEC-01` | `POST https://<owsec>:17001/api/v1/signup?...` with valid `X-INTERNAL-NAME` + `X-API-KEY` (from `owprov`, `mdu`, or another internal service) succeeds (`200 OK`) with stable UUID `id`; missing `X-INTERNAL-NAME` or invalid `X-API-KEY` returns `403`. |
| **T-03** | `MDU-SEC-01` | Calling `:17001/api/v1/signup?email=Alice.Test@Example.com&...` stores `"email": "alice.test@example.com"` and allows subscriber login via `POST /api/v1/suboauth2`. |
| **T-04** | `MDU-SEC-03`, `AC-SEC-08` | Retrying `:17001/api/v1/signup` with the **same** `(email, owner, operatorName:signupUUID)` returns `200 OK` with the same `id` without creating duplicate `Subscribers` rows or extra `ActionLink` emails when `resend=false` (including after verification); even after password setup and MFA enrollment, `currentPassword`, `lastPasswords`, `oauthType`, `oauthUserInfo`, `userTypeProprietaryInfo` (`authenticatorSecret == ""`, `mfa.enabled == false`, `mobiles == []`), `notes`, `validationEmail`, `validationURI`, and `currentLoginURI` are empty/default in the response while `SubDB` remains intact; calling with a **conflicting** `signupUUID` or `owner` for an existing email returns `400` without mutating the existing user. |
| **T-05** | `MDU-SEC-02`, `MDU-SEC-04`, `AC-SEC-01` | End-to-end happy path: `POST :17001/api/v1/signup` → `POST /api/v1/actionLink?action=signup_completion` → `PUT owprov/api/v1/subscriber?operation=emailVerified` → `POST /api/v1/suboauth2` login/refresh/logout → `GET :17001/api/v1/validateSubToken` all succeed without regressions to Residential flows. |
| **T-06** | `MDU-SEC-01` | Concurrent `POST :17001/api/v1/signup` requests for the same email never create two `Subscribers` rows. |
| **T-07** | `MDU-SEC-02`, `AC-SEC-05` | `GET`/`POST /api/v1/actionLink` rejects expired (`now > expires`), canceled (`canceled != 0`), already-completed/replayed (`completed != 0`), wrong-action (`SUB_FORGOT_PASSWORD`, `SUB_VERIFY_EMAIL`, or admin links on `signup_verification`/`signup_completion`; `SUB_SIGNUP` links on `email_verification`/`sub_email_verification`/`password_reset`/`sub_password_reset`), non-subscriber, already-verified (`waitingForEmailCheck == false`, including stale `resend` links after completion), and `suspended`/`blackListed` targets without mutating `Subscribers` or emitting `PUT owprov/api/v1/subscriber?operation=emailVerified`; failed DB writes suppress the `owprov` notification and success page. |

---

## 7. External sign-off items

- [ ] **OWPROV & MDU Service (`A-01`, `A-02`):** Confirm internal `POST :17001/api/v1/signup` auth (`X-INTERNAL-NAME` + `X-API-KEY`) and workflow-idempotency behavior (`T-01`–`T-04`), and confirm reliance on legacy `CompleteSubVerification()` → `PUT owprov/api/v1/subscriber?operation=emailVerified` for the happy path while `FU-01`/`FU-02` remain deferred.
- [ ] **MDU Service (`A-03`):** Confirm that MDU Service validates `tokenInfo` expiry (`created + expires_in > now`) and `userInfo` state (`userRole == "subscriber"`, `validated == true`, `!waitingForEmailCheck`, `!changePassword`, `!suspended`, `!blackListed`) on `GET :17001/api/v1/validateSubToken` responses until `FU-03` is implemented.
- [ ] **OWSUB (`A-01`):** Confirm forwarding original `Authorization: Bearer` token to OWPROV/MDU alongside service auth, and verify no regression on `/api/v1/oauth2` login/refresh/MFA/logout flows.
