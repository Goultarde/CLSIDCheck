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

## Warning

Penetration-testing tool, for authorized labs only. It actually starts the SYSTEM
services and instantiates the objects: run it against a snapshot.
