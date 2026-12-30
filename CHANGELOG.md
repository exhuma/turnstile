# Changelog


## Release 0.2.0 (2026-12-30)

An application can now let in only people with certain roles. Without

`required_roles`, nothing changes. The tables stay as they are.



### Added
- Let only people with certain roles in, with
  ``ClaimNames(required_roles=...)``

## Release 0.1.0 (2026-12-27)

The first release. Any version before 1.0 may change the interface.



### Added
- Report sign-ins, refusals and problems with the identity provider as
  logs and OpenTelemetry spans
- Sign in with an identity provider or as a fixed user, and create
  tokens for agents

