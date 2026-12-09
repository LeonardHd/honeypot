# Security Notice

This is an intentionally vulnerable local teaching application. Its catalog search
directly interpolates input into SQL, allowing a publication-filter bypass. All
three catalog records are synthetic; the hidden record is not a real secret.
There are no accounts, passwords, or authentication claims.

Do not deploy, expose, proxy, tunnel, or forward this server. Run only on a trusted
local machine, stop it after the exercise, and never add real data or credentials.
Loopback binding, Host/Origin checks, text-only rendering, and basic resource limits
are defensive conveniences, not a sandbox or production security guarantees.
Local processes can still access the application. SQLite expressions and threaded
HTTP handling are not comprehensively resource-isolated.

The documented SQL injection is expected teaching behavior. Other vulnerabilities
are not intentional. Report unexpected issues using a minimal synthetic example;
do not include personal data, credentials, or details of unrelated systems.

The README shows the exact parameterized replacement that removes the deliberate
injection flaw. That replacement alone does not make this a production server.
