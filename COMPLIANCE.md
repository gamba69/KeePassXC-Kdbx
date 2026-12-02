# KDBX format compliance matrix

This is the implementation inventory for KeePassXC.Kdbx. It distinguishes implemented behavior, conservative refusal, and pending fidelity work. A feature marked implemented has code and regression coverage; it is not an assertion of independent interoperability or successful execution on every platform. The external interoperability gate is still open.

## Normative references and scope

- [KeePass KDBX 4.1 specification](https://keepass.info/help/kb/kdbx.html)
- [Changes from KDBX 3.1 to 4.0](https://keepass.info/help/kb/kdbx_4.html)
- [Changes from KDBX 4.0 to 4.1](https://keepass.info/help/kb/kdbx_4.1.html)
- [KDBX 4.1 XML schema](https://keepass.info/help/download/KDBX_XML.xsd)
- [KeePass header-authentication history](https://keepass.info/help/kb/db_headerauth_upg.html)
- [KeePassXC reference format implementation](https://github.com/keepassxreboot/keepassxc/tree/develop/src/format)

No source code from those implementations is imported by this change. KeePass 1.x KDB is a different format and is outside this library's scope. The target is format interoperability, not reproduction of the KeePass application or arbitrary third-party plugins.

## Wire versions

| Wire version | Read | Create/write | Conversion |
| --- | --- | --- | --- |
| 3.0 and other 3.x minors | Best-effort legacy framing, read-only | Refused | Refused |
| 3.1 | Implemented subset | Implemented subset | Checked |
| 4.0 | Implemented subset | Implemented subset | Checked |
| 4.1 | Implemented subset | Implemented subset | Checked |
| Future 4.x minors | Best-effort 4.x framing, read-only | Refused | Refused |
| Other majors and KDB | Refused | Refused | Refused |

`CanRead` tests only whether the major framing can be attempted, not whether every file is supported. `CanWrite` tests whether an exact wire version is eligible for output. Both are in `KdbxFormatCapabilities`. Known header extensions and model features are checked before writing. The existing loss guard still refuses saving when an unsupported construct is detected. Unknown protected XML may require rejecting the read itself. All six conversions between writable versions are covered by the synthetic subset matrix in `FormatComplianceTests`; this does not certify conversion of arbitrary vaults. No cipher or KDF is automatically changed to enable a conversion.

## Binary format inventory

Legend: R = read, W = write, P = preserve semantic value across saves, G = regenerate on save. `Partial` and `Pending` are not compliance claims.

| Component | Wire applicability | R/W/P | Evidence or gap |
| --- | --- | --- | --- |
| Signatures and major/minor version | 3.1, 4.0, 4.1 | R/W/P | Exact minor on save; unsupported majors rejected |
| Outer field length and end (ID 0) | 3.x: UInt16; 4.x: UInt32 | R/W | Size and duplicate checks; terminator checked |
| Legacy comment (1) | 3.x | R/W/P | Opaque bytes, not encrypted; conversion to 4.x refused unless explicitly removed |
| Cipher UUID (2) | All | R/W/P | Known algorithms only |
| Compression (3) | All | R/W/P | None and GZip |
| Master seed (4) | All | R/W/G | Fresh 32 bytes |
| Transform seed (5), rounds (6) | 3.x | R/W/G seed; P rounds | AES-KDF only |
| IV / nonce (7) | All | R/W/G | Validated algorithm-specific length |
| Inner stream key (8), start bytes (9), stream ID (10) | 3.x | R/W/G key and start; P ID | Salsa20 / ChaCha20; legacy extensions subject to external validation |
| KDF dictionary (11) | 4.x | R/W/P known parameters | Unknown KDF UUID rejected; additional keys and future dictionary minor disable save |
| Public custom data (12) | 4.x | R/W/P raw dictionary | Known variant types; not encrypted; not interpreted as provider instructions |
| Unknown fields / generation-incompatible fields | All | Conditional read | No silent removal; refuse save or read where unsafe |
| Encrypted XML HeaderHash | 3.1 | R/W/G | Verify exact header bytes; missing hash permits only read-only recovery |
| Header SHA-256 / HMAC | 4.x | R/W/G | SHA before KDF; HMAC before decrypting payload |
| Stream start bytes / indexed hashed blocks | 3.x | R/W/G | Legacy integrity; not equivalent to 4.x Encrypt-then-MAC |
| HMAC-SHA-256 indexed blocks and empty terminal block | 4.x | R/W/G | Checked before delivery to decryptor |
| Inner header end (0), stream ID (1), stream key (2) | 4.x | R/W/G key; P ID | Validate required fields, lengths, duplication and terminator |
| Inner binary content and protection bit (3) | 4.x | R/W/P | Unknown flags and orphan data guarded; conversion to 3.x refused for protected binaries |
| Unknown inner fields | 4.x | Conditional read | Existing loss guard |
| Variant Dictionary version and types | 4.x | R/W/P | Major 1, minor 0 standard; minor extensions read if all types known. UInt32, UInt64, Boolean, Int32, Int64, string, byte array |
| AES-256-CBC / ChaCha20 | 3.x / 4.x | R/W | KeePass built-ins in modern specification; historical cipher availability differs |
| AES-128-CBC / Twofish-256-CBC | 3.x / 4.x | R/W | Existing KeePassXC/port extensions; not universal KeePass built-ins |
| AES-KDF | All | R/W | Standard and alternate AES UUID read, standard UUID written in 4.x |
| Argon2d / Argon2id v1.0 and v1.3 | 4.x | R/W/P version | Fresh salt; version 1.0 independent known answers; version 1.3 default |
| Argon2 secret / associated data, arbitrary plugin KDF | 4.x | Refused | Not implemented; no silent substitution |
| Composite key, encryption/HMAC key derivation | All | Implemented subset | Password, key file and host-provided component; provider protocol pending |
| Inner Salsa20 and ChaCha20 | All | R/W | Stateful stream; generated key lengths 32 / 64 bytes. Other historical stream IDs are rejected |

Resource limits from the 0.2 branch are deliberate implementation constraints, not the full numeric ranges permitted by the format. The current Argon2 implementation requires byte memory values divisible by 1024, bounded salt length, and local work limits. Arbitrary external encryption/KDF plugins are not supported. Complete interoperability with KeePass/KeePassXC versions and plugins requires external fixtures and validation.

## XML inventory (0.3.2)

Typed model support has expanded; this is not yet certification of arbitrary databases. The forward reader traverses document, group, entry and history containers without XDocument. The writer emits those containers via XmlWriter. Local XElement fragments still map scalar fields, metadata (including the legacy binary pool), and individual composite values. Unknown XML remains guarded until the lossless round-trip stage.

| Schema area | Implemented model | Remaining |
| --- | --- | --- |
| KeePassFile / Root | Meta, Group, DeletedObjects (UUID, DeletionTime) | Full synchronization and opaque ordering |
| Meta | Name/description/user, their change dates, Generator, SettingsChanged, MaintenanceHistoryDays, Color, master-key policy and change date, recycle/history settings, template and UI references | UInt32 maintenance interval and legal policy ranges checked; remaining optional-element fidelity |
| MemoryProtection | Password, Title, UserName, URL, Notes flags | New standard fields use attached database defaults; existing protection flags preserved. Not process-memory encryption |
| CustomIcons / binaries | Typed mapping, inline binary values normalized to pool references | Legacy protected binary definitions, opaque and unreferenced objects, alternate encodings |
| CustomData | Ordered key/value lists in Meta, Group, Entry; optional Meta item modification time | Unknown attributes, other contexts and extension semantics |
| Group | DefaultAutoTypeSequence, LastTopVisibleEntry, PreviousParentGroup, Tags, CustomData, previous group properties | Mixed order retained; inherited search/auto-type settings exposed. Host-specific execution and default sequence semantics remain outside the model |
| Entry | QualityCheck, PreviousParentGroup, CustomData, previous entry properties | Optional-element and opaque extension fidelity |
| Times | Existing timestamps and full unsigned 64-bit UsageCount | Absent container and fields preserved; invalid or legacy encodings still subject to loss guard |
| History | Forward traversal including protected strings in document order; copies new typed fields | Count and estimated-byte retention, restore without aliasing; exact reference-application size estimator and full snapshot validation pending |
| DeletedObjects / recycle bin | Read/write tombstones; permanent deletion records descendants, repeat delete in recycle bin is permanent | Restore to previous parent (4.1) or explicit destination/root; merge/synchronization semantics pending |
| Unknown XML | Read-only or reject when protected content cannot safely be processed | Lossless opaque preservation in 0.3.3 |

## Version-gated XML features

| Feature | 3.1 | 4.0 | 4.1 | Current behavior |
| --- | --- | --- | --- | --- |
| Legacy HeaderHash / Meta Binaries | Yes | No | No | Implemented |
| Binary timestamps | No | Yes | Yes | Implemented |
| Group/Entry CustomData; SettingsChanged | No | Yes | Yes | Preflight requires 4.x |
| Group tags, QualityCheck, PreviousParentGroup | No | No | Yes | Conservative preflight requires 4.1; KeePass migration may permit previous-parent references in older versions |
| Icon metadata; Meta CustomData modification time | No | No | Yes | Preflight requires 4.1 |
| Meta CustomData key/value | Yes | Yes | Yes | Implemented |

## Remaining gates

1. Remaining schema details: protected legacy binary definitions, local-fragment streaming, optional scalar presence outside Times, icon/reference validation, and external validation of host semantics. Live UUID uniqueness and legal numeric policy domains are validated at save time. The model is not a synchronization engine.
2. Preserve unknown extensions and unreferenced items or reject unsafe saves, including protected unknown elements.
3. Verify credential provider protocols, Key File variants, DPAPI/key provider interoperability and KeePassXC TOTP/passkey attributes. Browser, SSH and other plugin data must survive round trips; no plugin execution engine is promised.
4. Generate and inspect independent 3.1/4.0/4.1 fixtures using KeePass and KeePassXC, including every claimed cipher/KDF combination and conversion. Record exact versions and outcomes. Run the strict release/coverage build and Native AOT before declaring a release candidate.

All new tests run through the existing build pipeline. No coverage thresholds have been relaxed.

## Schema audit details

Reviewed the published KDBX 4.1 XML schema (`TMeta`, `TMemoryProtectionConfig`, `TCustomIcon`, `TProtectedBinaryDef`, `TProtectedBinary`, `TProtectedString`, `TCustomData`, `TCustomDataWithTimes`, `TRoot`, `TDeletedObjects`, `TTimes`, `TGroup`, `TEntry`, `TAutoType`) and KeePassXC group inheritance/move behavior. Standard typed vocabulary is mapped, except the explicitly listed legacy/opaque cases. The schema includes constructs for unencrypted XML exports (e.g. `ProtectInMemory`); importing arbitrary XML exports is not the encrypted KDBX file contract. The XSD depicts entries followed by groups, but the reader accepts and the writer preserves mixed order rather than discarding it. Full schema validation, exact optional presence outside the newly handled timestamp fields, and independent application fixtures are still release gates.
