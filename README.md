# CLSIDCheck

COM activation validator for KrbRelay / `CoGetInstanceFromIStorage` abuse.

Tests local activation of service-backed CLSIDs (SYSTEM / NetworkService) without
relaying. It deterministically rules out the two failures a plain registry read cannot
guarantee: the service being disabled and activation being access-denied for your token.

Activation is probed with `CoCreateInstance(CLSCTX_LOCAL_SERVER)`, which starts the
out-of-process service regardless of the client bitness, so a single anycpu binary is
enough (no x86/x64 split).

## Build

    csc /nologo CLSIDCheck.cs              # Windows / .NET Framework
    mcs /out:CLSIDCheck.exe CLSIDCheck.cs  # mono (anycpu)

## Usage

    CLSIDCheck.exe                 # passive: launch-permission check, starts nothing (default)
    CLSIDCheck.exe -s | --scan     # active: probe every candidate (starts the services)
    CLSIDCheck.exe -f | --first    # active: stop at the first ACTIVABLE
    CLSIDCheck.exe -c <clsid>...   # active: probe only the given CLSIDs
    CLSIDCheck.exe -ra [clsid]...  # active: read the negotiated auth level (ReplayDetect) per candidate
    CLSIDCheck.exe -r | --replay   # passive: registry hint of the DCOM auth level (ReplayDetect proxy)
    CLSIDCheck.exe -L | --list     # print candidate CLSIDs, one per line (for scripting)
    CLSIDCheck.exe -h | --help     # help

Passive mode reads the registry and evaluates each AppID LaunchPermission against the
current token. It starts nothing, but it predicts launch permission only, not the
authentication level: a candidate still has to be confirmed at the relay. The active
modes actually start the SYSTEM services, so run them against a snapshot.

Only DISABLED is a reliable "no". ACCESS DENIED is not: KrbRelay only needs the service
to start and authenticate back, which often happens before the object access check
(e.g. CLSID 000c101c relays despite CoCreateInstance returning access-denied).

A `[+] ACTIVABLE` result passed both the service-startable and activation-allowed checks
for your token. Run it in the same context as the relay. The authentication level
(whether it is relayable to LDAP) still has to be confirmed at the relay or with
OleViewDotNet.

### Replay hint (`-r`)

The real predictor of a winning CLSID is the authentication level negotiated when the
service authenticates back: if integrity is requested (the `ReplayDetect` GSS flag), the
relayed `ldap_modify` is rejected with `LDAP_OPERATIONS_ERROR` because the relayer has no
session subkey to sign it. That flag is only visible at the relay.

`-r` reads a best-effort proxy from the registry: the DCOM `AuthenticationLevel` under the
AppID, else the machine default `LegacyAuthenticationLevel`. It prints only the no-integrity
candidates (level `< 5`, e.g. CONNECT) and hides the rest. It is a hint, and a partial one:
most services set their level in `CoInitializeSecurity`, which is invisible in the registry,
so an empty or short list means nothing. The real `ReplayDetect` shows only at the relay.
Confirm with KrbRelay or `Find-Winner.ps1`, which uses the relay itself as the oracle.

### Negotiated auth level (`-ra`)

`-ra` is the active, more reliable local read. It activates each candidate and calls
`CoQueryProxyBlanket` on the proxy to read the authentication level actually negotiated with
the service, which reflects the service's own `CoInitializeSecurity` (invisible to `-r`).
The client floor is CONNECT, so the level is `max(CONNECT, server requirement)`: `>= 5`
(PKT_INTEGRITY) is flagged `[-]` (integrity, ReplayDetect, likely loser), below is `[+]`
(no integrity, likely winner). It starts the services, so run it against a snapshot, and it
is still an approximation (inbound vs outbound, dynamic cloaking). The relay stays the ground
truth; confirm with `Find-Winner.ps1`.

## Warning

Penetration-testing tool, for authorized labs only. It actually starts the SYSTEM
services and instantiates the objects: run it against a snapshot.
