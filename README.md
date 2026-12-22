# CLSIDCheck

COM activation validator for KrbRelay / `CoGetInstanceFromIStorage` abuse.

Tests local activation of service-backed CLSIDs (SYSTEM / NetworkService) without
relaying. It deterministically rules out the two failures a plain registry read cannot
guarantee: the service being disabled and activation being access-denied for your token.

## Build

    csc /nologo CLSIDCheck.cs              # Windows / .NET Framework
    mcs /out:CLSIDCheck.exe CLSIDCheck.cs  # mono

## Usage

    CLSIDCheck.exe                                        # enumerate and test all candidates
    CLSIDCheck.exe 8f5df053-3013-4dd8-b5f4-88214e81c0cf   # test a specific CLSID

A `[+] ACTIVABLE` result passed both the service-startable and activation-allowed checks
for your token. Run it in the same context as the relay. The authentication level
(whether it is relayable to LDAP) still has to be confirmed at the relay or with
OleViewDotNet.

## Warning

Penetration-testing tool, for authorized labs only. It actually starts the SYSTEM
services and instantiates the objects: run it against a snapshot.
