# KDBX format compliance matrix

## Fidelity boundaries for integration

| Concern | Supported contract / boundary |
| --- | --- |
| Exact output versions | 3.1, 4.0, 4.1; other minor versions are not writable. |
| Time precision | KDBX 4 rejects represented fractional seconds regardless of source version; KDBX 3.1 preserves them. |
| Attachments | Case-sensitive names unique per entry or snapshot; ambiguous duplicates block ordinary writing. Decoded repeated pool references own independent arrays. |
| REF UUID | Uses wire UUID bytes; duplicate, empty and detached live identifiers do not resolve arbitrarily. History is excluded. |
| Unknown XML | Retained only at supported boundaries; missing opaque owners or anchors block ordinary saves. Typed clone and explicit typed-only export do not transfer opaque content. |
| Credential carriers | Storage round trips do not certify authenticator, browser, SSH agent, KeeShare or hardware operation. |

The 0.3.6.10 evidence is recorded in [TESTING.md](TESTING.md). It includes a packaged tester self-test without installed external applications; it is not a rerun of the independent CLI matrix.

This is the implementation inventory for KeePassXC.Kdbx. It distinguishes implemented behavior, conservative refusal, and pending fidelity work. A feature marked implemented has code and regression coverage; it is not an assertion of independent interoperability or successful execution on every platform. Independent CLI evidence is available for the tested subset (see External interoperability evidence); the 0.3.6.10 full-build regression and packaged Native AOT self-test passed. The recorded independent CLI run is for 0.3.5.5, not 0.3.6.10 or later. Manual hardware/application scenarios and a new independent run remain unverified.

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
| Inner binary content and protection bit (3) | 4.x | R/W/P | Unknown flags guarded; orphan data retained as distinct pool items; conversion to 3.x refused for protected binaries |
| Unknown inner fields | 4.x | Conditional read | Existing loss guard |
| Variant Dictionary version and types | 4.x | R/W/P | Major 1, minor 0 standard; minor extensions read if all types known. UInt32, UInt64, Boolean, Int32, Int64, string, byte array |
| AES-256-CBC / ChaCha20 | 3.x / 4.x | R/W | KeePass built-ins in modern specification; historical cipher availability differs |
| AES-128-CBC / Twofish-256-CBC | 3.x / 4.x | R/W | Existing KeePassXC/port extensions; not universal KeePass built-ins |
| AES-KDF | All | R/W | Standard and alternate AES UUID read, standard UUID written in 4.x |
| Argon2d / Argon2id v1.0 and v1.3 | 4.x | R/W/P version | Fresh salt; version 1.0 independent known answers; version 1.3 default |
| Argon2 secret / associated data, arbitrary plugin KDF | 4.x | Refused | Not implemented; no silent substitution |
| Composite key, encryption/HMAC key derivation | All | Implemented subset | Password, key file, static host component and dynamic host challenge-response composition; real-device certification pending |
| Inner Salsa20 and ChaCha20 | All | R/W | Stateful stream; generated key lengths 32 / 64 bytes. Other historical stream IDs are rejected |

Resource limits from the 0.2 branch are deliberate implementation constraints, not the full numeric ranges permitted by the format. The current Argon2 implementation requires byte memory values divisible by 1024, bounded salt length, and local work limits. Arbitrary external encryption/KDF plugins are not supported. Complete interoperability with KeePass/KeePassXC versions and plugins requires external fixtures and validation.

## XML inventory

Typed model support has expanded; this is not yet certification of arbitrary databases. The forward reader traverses document, group, entry and history containers without XDocument. The writer emits those containers via XmlWriter. Local XElement fragments still map scalar fields, metadata excluding the streamed legacy binary pool, and individual composite values. Direct opaque extensions and supported attributes on structural containers now have same-version preservation; other unknown XML remains guarded.

| Schema area | Implemented model | Remaining |
| --- | --- | --- |
| KeePassFile / Root | Meta, Group, DeletedObjects (UUID, DeletionTime) | Full synchronization and opaque ordering |
| Meta | Name/description/user, their change dates, Generator, SettingsChanged, MaintenanceHistoryDays, Color, master-key policy and change date, recycle/history settings, template and UI references | UInt32 maintenance interval and legal policy ranges checked; remaining optional-element fidelity |
| MemoryProtection | Password, Title, UserName, URL, Notes flags | New standard fields use attached database defaults; existing protection flags preserved. Not process-memory encryption |
| CustomIcons / binaries | Typed mapping, inline binary values normalized to pool references | Legacy protected binary definitions, opaque reference semantics, alternate encodings; unreferenced objects retained |
| CustomData | Ordered key/value lists in Meta, Group, Entry; optional Meta item modification time | Unknown attributes, other contexts and extension semantics |
| Group | DefaultAutoTypeSequence, LastTopVisibleEntry, PreviousParentGroup, Tags, CustomData, previous group properties | Mixed order retained; inherited search/auto-type settings exposed. Host-specific execution and default sequence semantics remain outside the model |
| Entry | QualityCheck, PreviousParentGroup, CustomData, previous entry properties | Optional-element and opaque extension fidelity |
| Times | Existing timestamps and full unsigned 64-bit UsageCount | Absent container and fields preserved; invalid or legacy encodings still subject to loss guard |
| History | Forward traversal including protected strings in document order; copies new typed fields | Count and estimated-byte retention, restore without aliasing; exact reference-application size estimator and full snapshot validation pending |
| DeletedObjects / recycle bin | Read/write tombstones; permanent deletion records descendants, repeat delete in recycle bin is permanent | Restore to previous parent (4.1) or explicit destination/root; merge/synchronization semantics pending |
| Unknown XML | Preserve direct unknown children and supported attributes of KeePassFile, Meta, Root, Group, Entry; re-encrypt protected leaf bytes | Unknown nested fields in known composite values, opaque reference semantics, unsupported protected structures, arbitrary extension semantics |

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
3. Verify real-device challenge-response, cross-application key files, TOTP and passkey operation; DPAPI and other application-specific key providers remain unsupported except for already-derived static components. Browser, SSH and other plugin data must survive independent round trips; no plugin execution engine is promised.
4. Generate and inspect independent 3.1/4.0/4.1 fixtures using KeePass and KeePassXC, including every claimed cipher/KDF combination and conversion. Record exact versions and outcomes. Run the strict release/coverage build and Native AOT before declaring a release candidate.

All new tests run through the existing build pipeline. No coverage thresholds have been relaxed.

## Schema audit details

Reviewed the published KDBX 4.1 XML schema (`TMeta`, `TMemoryProtectionConfig`, `TCustomIcon`, `TProtectedBinaryDef`, `TProtectedBinary`, `TProtectedString`, `TCustomData`, `TCustomDataWithTimes`, `TRoot`, `TDeletedObjects`, `TTimes`, `TGroup`, `TEntry`, `TAutoType`) and KeePassXC group inheritance/move behavior. Standard typed vocabulary is mapped, except the explicitly listed legacy/opaque cases. The schema includes constructs for unencrypted XML exports (e.g. `ProtectInMemory`); importing arbitrary XML exports is not the encrypted KDBX file contract. The XSD depicts entries followed by groups, but the reader accepts and the writer preserves mixed order rather than discarding it. Full schema validation, exact optional presence outside the newly handled timestamp fields, and independent application fixtures are still release gates.

## Opaque-content fidelity boundary

Unknown direct children of KeePassFile, Meta, Root, Group and Entry (including history entries) are retained as local XML fragments. Existing sibling slots are replayed; ordinary String and Binary slots are keyed by their names, group/entry slots follow current mixed child order, and newly introduced typed fields are appended in normal writer order. Supported structural attributes and explicit prefixed namespace declarations are retained. Protected leaf content is decoded as bytes and re-encrypted with the fresh inner stream, not copied as old ciphertext. Unqualified unknown elements are distinguished from misplaced standard names. Ambiguous or unresolved reference attributes (`Ref`), ambiguous protected structures, unsupported nested fields outside the covered composite boundaries, unsupported headers/KDF parameters and unknown flag bits remain fail-closed.

Unreferenced pool objects are kept individually with their protection bit, even if byte-identical. Known references are rebuilt by value/protection flag; when a validated opaque Ref is present, all original pool addresses are pinned (including sparse 3.x IDs), and new data is appended. Without opaque references, original numeric IDs are not promised and removed known attachments are not retained merely because they once belonged to the pool. With pinned addresses, removed or changed typed attachments can remain in the encrypted pool to protect opaque references. By default the original version is pinned while opaque content or orphan data is present. Only an explicitly registered compatibility declaration can permit a restricted class of direct XML extensions to cross supported versions. Removing an owner with opaque content causes a preflight refusal. There is no public arbitrary-XML editing/clone contract yet. This is a partial lossless round-trip implementation, not a universal plugin semantics or XML byte-equivalence guarantee. Remaining open cases include arbitrary descendants of scalar values, optional presence outside the covered containers, lexical namespace/QName semantics after model moves, arbitrary extension semantics, and unknown binary header semantics.


### Nested preservation and reference diagnostics

| Area | Implemented | Remaining boundary |
| --- | --- | --- |
| Times, MemoryProtection, AutoType | Direct unknown children and supported attributes; selected scalar attributes; protected leaf bytes re-encrypted | Unique associations are anchored by window/sequence; complex scalar values remain guarded |
| CustomData and CustomIcons | Nested opaque children/attributes on items and icons, keyed by item key or icon UUID | Ambiguous duplicate/changed anchors refused; original sibling layout replayed |
| Binary references | Valid unqualified decimal opaque Ref values pin all original addresses, including sparse 3.1 IDs | Unknown reference syntax/semantics not interpreted; missing IDs block save |
| Optional XML | Explicit empty CustomData, CustomIcons, History, DeletedObjects; absent default AutoType/MemoryProtection | No full lexical or all-element presence guarantee; conversion can normalize empty collections |
| Typed reference integrity | GetReferenceIssues reports invalid live/icon/deletion identifiers, stale group/icon/UI links and history UUID discrepancies without modifying data | Stale links can be legitimate; advisory, not a plugin-level referential-integrity guarantee |
| Unknown outer/inner fields | Existing refusal policy, with Header.UnsupportedContent diagnostic for readable unsupported headers | Unknown cryptographic field semantics cannot safely be copied across regenerated seeds/keys |

Nested opaque anchors are checked before save when identifiable from the model; the emitter also verifies all anchored fields against generated XML before the atomic replacement. `Content.PreservedNestedAnchorMissing` is a preflight barrier. Existing format limits and protection against unknown protected structures remain in force. Independent CLI evidence covers selected round trips, not all opaque content or plugin semantics.

### Compatibility policy and export

| Area | Implemented | Boundary |
| --- | --- | --- |
| String / Binary | Direct opaque children and selected attributes, keyed by field name; protected String values processed in actual sibling order | Unsupported complex scalar content, duplicate and missing anchors refused |
| History | Direct opaque children and supported container attributes; replay sibling slots with live history | No plugin-specific interpretation or history merge semantics |
| DeletedObjects | Direct opaque children and selected tombstone attributes; keyed by UUID | Duplicate/missing opaque anchors refused |
| AutoType Association | Direct extensions and selected attributes keyed by unique window/sequence pair | Editing or deleting the anchor is not an implicit permission to lose opaque data |
| Strict | Default, preserves supported opaque content at source version | Unsupported content stays non-saveable |
| Preserve | Trusted registered declarations for exact namespaced, unprotected, reference-free direct XML fragments | No arbitrary header copying, content transformation, plugin parsing, or protected/nested extension conversion |
| AllowDataLoss | Explicit typed-model export to new encrypted path, separate from Save and SaveAs | Only retained opaque XML/pool data and presentation metadata can be omitted; unsupported/ambiguous input and unknown header fields still block export |

`GetCompatibilityReport` returns structural, non-secret diagnostics, including owner UUIDs when available. It is not a full per-node loss manifest, and does not replace mandatory model validation. The extension interface is a narrow, explicit Native AOT-compatible declaration rather than a general plugin execution engine. Unknown header/KDF semantics remain fail-closed under every policy. No authentication, integrity, or resource-limit bypass is provided. Independent application interoperability beyond the tested subset remains a release gate.

## Credential and extension inventory

| Feature | Implementation | Remaining evidence / limit |
| --- | --- | --- |
| Key files | XML v1/v2, 32-byte raw, 64-character hex generation and parsing; arbitrary-file SHA-256 reading | Independently generated fixtures and malformed XML policy audit |
| KeePassXC HMAC-SHA1 challenge-response | KDBX 3 master seed and KDBX 4 KDF seed composition via explicit borrowed providers | Real YubiKey/OnlyKey device, slot and cross-application tests; no native drivers |
| TOTP | RFC 6238 SHA-1/256/512, Steam, legacy KeePassXC, otpauth, KeeOtp and KeePass 2 TimeOtp secret representations | Independent application tests; HOTP and unknown encoders not implemented |
| Passkey | Detached field snapshots with PEM, credential ID, relying party, user handle, username, flags and future attributes | No WebAuthn authentication, key/identifier validation or external import/export certification |
| KeeShare / SSH Agent / Browser | Known carriers detected; ordinary encrypted model preserves values subject to wire version and loss guards | No plugin execution or synchronization; independent round-trip verification pending |

References: [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238), [KeePass OTP fields](https://keepass.info/help/base/placeholders.html#otp), and KeePassXC `src/keys/CompositeKey.cpp`, `src/format/Kdbx3Reader.cpp`, `src/core/Totp.cpp`, `src/core/EntryAttributes.cpp`, `src/core/CustomData.cpp`, `src/keeshare/KeeShare.cpp`, `src/sshagent/KeeAgentSettings.cpp`, `src/browser/BrowserService.cpp`. The implementation is independent; no reference implementation source is copied.

## External interoperability evidence

The separate Compatibility Tester implements a selected independent external CLI matrix and five manual scenarios. It records PASS, FAIL and NOT TESTED for the tested versions and configurations. A successful local packaged-tool smoke test does not establish external interoperability. OnlyKey transport, exhaustive independent KeePass 2 creation, actual KeeShare synchronization, SSH agent operation, browser authentication and hardware certification are not implied by the matrix; actual manual and external results remain required. See [tester guide](tools/KeePassXC.Kdbx.CompatibilityTester/README.md).

### Recorded external results

The report from the external Compatibility Tester run on Windows (2026-12-02, library 0.3.5.5, KeePassXC 2.8.0, KeePass 2.62, KPScript 2.62) contains 101 PASS, 0 FAIL and 23 NOT TESTED individual records, excluding the aggregate row. These are historical observations for the tested executable, not a fresh execution of the current library. They include 54 KeePassXC cases, 34 KeePass 2 cases, nine version-conversion cases, two external fixture cases and two successful preflight checks. The 23 untested records include 16 cipher combinations excluded from the stock KeePass 2 matrix, independent KeePass 2 database creation, and six manual/device records.

KeePassXC round trips retained 3.1, 4.0 and 4.1, including 4.1 group tags and QualityCheck. KeePass 2 opened and rewrote the tested AES 3.1 inputs as 4.0, while its tested 4.0/4.1 cases retained their version. Both applications passed the tested key-file combinations. The separate library conversion cases passed; those are not independent CLI checks for every conversion. TOTP and stored credential-carrier checks passed for KeePassXC; actual WebAuthn and hardware were not tested. A stock KeePass 2 cipher exclusion does not establish compatibility with a plugin.

### Text fidelity and validation

Variant-dictionary strings are strictly encoded and decoded as UTF-8. Typed model text is validated before key derivation on save. Protected string values use strict UTF-8 and ordinary XML values must be valid XML 1.0 text. The writer entitizes carriage returns instead of replacing or normalizing them. These changes are covered by synthetic regression cases for all writable versions, pending execution on the current revision. No claim of full arbitrary XML fidelity follows from them.
