# Static Analysis of a .NET RAT Sample (SHA256 07e3fb1a…395d3)

**Author:** Parth · **Date:** December 2026 · **Type:** Static triage and code review (sample was never executed)

## Summary

This write-up covers a 66 KB .NET executable obtained from MalwareBazaar, where it was tagged AsyncRAT. Static analysis shows a name-obfuscated .NET implant with an AES-encrypted configuration, RSA signature verification of its settings, a Pastebin-style C2 lookup, a command handler that includes a `passload` command, and the ability to load plugin assemblies into memory with `Assembly.Load`. The overall structure closely resembles the publicly available AsyncRAT client, so the sample is **likely AsyncRAT or a fork of it**. That attribution is not yet confirmed, because the configuration has not been decrypted.

**Status:** triage and code review done. Config decryption, extractor and YARA rule are still to do.

## Sample details

| Field | Value |
| --- | --- |
| SHA256 | `07e3fb1ab64b52ccd31861c4d64e3caed4e877094fe265b01425452cbbe395d3` |
| SHA1 | `0d4f4b381b6b79f30b4a690aa0b47e75cb0cceb1` |
| MD5 | `65a576581078ba89f79b1b3f7033776a` |
| Size | 67,584 bytes |
| Format | PE32, GUI, Intel 386, .NET assembly (CLR 4.0.30319) |
| Compile timestamp | 2023-04-10 22:36:37 UTC (can be forged, treat as a hint only) |
| Internal name | `Stub.exe` |
| Entry point | `0x11b1e` |
| Source | MalwareBazaar |

The binary is not uploaded to this repository. Use the SHA256 above to fetch it from MalwareBazaar.

## Lab setup

REMnux VM with host-only networking, a clean snapshot taken before work began, and no shared clipboard or drag-and-drop. The sample was handled only inside the VM and renamed to `sample.bin` with the execute bit removed. Tools used: `diec` (Detect It Easy), `exiftool`, `floss`, `capa`, `monodis`, `ilspycmd`.

## Triage

**File identification.** `file` and Detect It Easy identify a PE32 .NET assembly. Detect It Easy reports the compiler as VB.NET and reports no packer or obfuscator, although the type and namespace names are clearly randomised (for example `XAaRYqXDPzsi.EiZMQiuQQKkzVXu`). The tool output and the observed names disagree, which is a reminder that detection tools miss many obfuscators.

**Strings.** FLOSS does not deobfuscate strings in .NET binaries, so only plain API and type names were useful. These point to a decrypt-then-load pattern:

- `DownloadFile`, `DownloadString`, `GetTempPath`, `GetTempFileName`, `%AppData%`
- `FromBase64String`, `AesCryptoServiceProvider`, `CreateDecryptor`
- `Load`, `InvokeMember`, and the string `passload`

**capa highlights.** capa reports reflective code loading (T1620), debugger, sandbox and VM detection, keylogging (T1056.001), clipboard access (T1115), scheduled-task persistence (T1053.005), WMI (T1047), registry modification (T1112), mutex creation, self-deletion via `COMSPEC`, and TCP/UDP socket and DNS communication.

## Code review

The sample was decompiled with `ilspycmd` into 27 C# files. Class names stay random, so the labels below are my own, inferred from behaviour.

| Obfuscated class | My label | Evidence |
| --- | --- | --- |
| `OvwBWxeQDFuYfKw` | Entry point | Contains `Main()` |
| `YYOqsedhmeuhVLT` | Settings | Holds encrypted config fields and the decryption routine |
| `QVznHbQIhozD` | AES helper | Base64-decodes, then decrypts with `AesCryptoServiceProvider` |
| `RqUHmLNRaGazB` | C2 client | Calls `DownloadString` and splits the result on `:` |
| `MKSMewvtYgor` | Command handler | Compares incoming commands, including `passload`; loads a `Dll` payload with `Assembly.Load` |

### Execution flow in `Main()`

1. Sleep for a configured number of seconds (plain text value `3`).
2. Decrypt the settings and verify an RSA signature over them; exit if either step fails.
3. Run a mutex check; exit if it fails.
4. Depending on three boolean settings, run an anti-analysis routine, an install or persistence routine, and an optional process-critical routine, then start a separate thread if a fourth setting is true.
5. Loop forever: if not connected, connect to C2, then sleep 5 seconds.

The mapping of each boolean to a specific feature is inferred from structure and from capa results, and still needs to be confirmed in the decompiled routines.

### Settings and decryption

The Settings class holds around a dozen Base64 strings. A master key (itself Base64) is decoded first and passed to the AES helper, which then decrypts every other field at startup. After decryption the code verifies an RSA-SHA256 signature using an embedded X.509 certificate, which means a server-side signing key protects the settings from tampering. The install folder is stored in plain text as `%AppData%`.

### C2 and plugins

- The C2 client downloads a text file from a URL held in the encrypted settings and splits it on `:`. This matches a dead-drop pattern where the host and port are kept on a paste site.
- The command handler accepts a `passload` command and, for plugin commands, takes a `Dll` byte array, decompresses it, and loads it with `Assembly.Load`. A separate command downloads a file to disk from a `link` value.

## MITRE ATT&CK (from capa, not yet validated dynamically)

| Tactic | Techniques |
| --- | --- |
| Execution | WMI (T1047) |
| Persistence | Scheduled Task (T1053.005) |
| Defense evasion | Obfuscated Files or Information (T1027), Deobfuscate/Decode (T1140), Reflective Code Loading (T1620), Sandbox Evasion (T1497.001), File Deletion (T1070.004) |
| Collection | Keylogging (T1056.001), Clipboard Data (T1115) |
| Discovery | System, account, process, file and registry discovery (T1082, T1087, T1057, T1083, T1012) |

## Indicators

Only file hashes are confirmed so far (see Sample details). Network indicators will be added after the configuration is decrypted, and will be defanged (for example `hxxp://example[.]com`).

## Limitations

- No dynamic analysis was done, so behaviour above is inferred from static evidence.
- The configuration is still encrypted, so family, C2 and mutex are unconfirmed.
- Field and class labels are my interpretation, not recovered original names.

## Next steps

1. Read the AES helper to recover key derivation and the decrypt routine.
2. Write a Python extractor that decrypts the config directly from the raw sample.
3. Write and test a YARA rule against same-family samples and clean .NET binaries.
4. Add defanged network indicators and update this report.
