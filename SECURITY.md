# Security policy

## Report a problem in private

Use GitHub's private report:
[Report a vulnerability](https://github.com/suquant/wgrest/security/advisories/new). Do not open a
public issue. Say which version, what an attacker needs and what they get. Send no real keys.

## Supported versions

| Version | Security fixes |
|---|---|
| 3.x | yes, until 6 months after 4.0 |
| 1.x, 2.x | no |

wgrest never updates by itself. Switch on the security notice in Settings, or watch releases on
GitHub, then run `wgrest upgrade`.

What the design protects and what it does not: [security](docs/security.md). Problems in `fv`, the
program of ForestVPN, go to ForestVPN.
