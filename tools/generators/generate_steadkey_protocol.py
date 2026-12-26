#!/usr/bin/env python3
"""Generate all language bindings from protocol/steadkey-private.json."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "protocol/steadkey-private.json"
VECTOR_SOURCE = ROOT / "protocol/steadkey-private-vectors.json"


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def ident(value: str, prefix: str = "") -> str:
    normalized = re.sub(r"[^A-Za-z0-9]+", "_", value).strip("_").upper()
    if not normalized or normalized[0].isdigit():
        normalized = "_" + normalized
    return prefix + normalized


def uuid_bytes(value: str) -> list[int]:
    compact = value.replace("-", "")
    if not re.fullmatch(r"[0-9a-fA-F]{32}", compact):
        raise ValueError(f"invalid UUID: {value!r}")
    return list(reversed(bytes.fromhex(compact)))


def uuid_initializer(value: str) -> str:
    return "BLE_UUID128_INIT(" + ", ".join(f"0x{byte:02x}" for byte in uuid_bytes(value)) + ")"


def validate(spec: dict) -> None:
    if spec.get("schemaVersion") != 1 or spec.get("protocolVersion") != 1:
        raise ValueError("schemaVersion and protocolVersion must both be 1")
    if not 256 <= spec.get("maxPlaintextBytes", 0) <= 65535:
        raise ValueError("maxPlaintextBytes must fit the protocol length field")
    if (spec.get("maxRecordBytes") != 2048 or spec["main"]["transport"].get("maxMessageBytes") != 2048 or
            spec["main"]["transport"].get("frameHeaderBytes") != 9 or
            len(spec["main"]["transport"].get("frameHeader", [])) != 4):
        raise ValueError("main private records must retain the existing 2048-byte relay limit")

    ids = spec["nativeVaultIds"]
    if (ids["layoutVersion"], ids["itemBytes"], ids["residentPasskeyBytes"], ids["lookupNameBytes"],
            ids["totpHashPrefixBytes"]) != (8, 15, 32, 15, 7):
        raise ValueError("unsupported native Vault ID layout")
    if ids["alphabet"] != "abcdefghijklmnopqrstuvwxyz0123456789" or ids["totpPrefixAlphabet"] != "0123456789abcdef":
        raise ValueError("native IDs must retain the canonical lowercase ASCII alphabets")

    common = spec.get("common", {})
    envelope = common.get("responseEnvelope", {})
    logical = common.get("logicalFragmentation", {})
    if (envelope.get("fields") != ["version", "requestId", "status", "result", "errorContext"] or
            envelope.get("requestIdBits") != 64 or envelope.get("resultOnError") != "null"):
        raise ValueError("common response envelope must retain its five stable fields")
    context = envelope.get("errorContext", {})
    if (context.get("type") != "map" or context.get("optional") is not True or
            context.get("maxEntries", 0) < 1 or context.get("maxBytes", 0) < 1 or
            not isinstance(context.get("fields"), dict)):
        raise ValueError("common errorContext must be a bounded optional map")
    expected_context_fields = {"field", "constraint", "requiredBytes", "availableBytes"}
    if set(context["fields"]) != expected_context_fields:
        raise ValueError("common errorContext fields changed without updating the contract")
    if (logical.get("fields") != ["messageId", "fragmentIndex", "fragmentCount", "totalBytes", "offsetBytes"] or
            logical.get("integerEncoding") != "uint32 big-endian" or logical.get("headerBytes") != 20 or
            logical.get("maxFragments", 0) < 1):
        raise ValueError("common logical fragment header must remain 20-byte big-endian")
    record = spec["main"].get("record", {})
    max_header = 33 + record.get("operationNameMaxBytes", 0)
    if spec["maxPlaintextBytes"] + record.get("tagBytes", 0) + max_header != spec["maxRecordBytes"]:
        raise ValueError("maxPlaintextBytes must include the maximum header and GCM tag budget")

    operation_rules = spec["main"]["record"]
    try:
        operation_name = re.compile(operation_rules["operationNamePattern"], re.ASCII)
    except re.error as error:
        raise ValueError(f"invalid operationNamePattern: {error}") from error
    max_operation_bytes = operation_rules["operationNameMaxBytes"]
    names = [entry["name"] for entry in spec["main"].get("operations", [])]
    if not names or len(names) != len(set(names)):
        raise ValueError("operation names must be nonempty and unique")
    for name in names:
        if not operation_name.fullmatch(name) or len(name.encode("utf-8")) > max_operation_bytes:
            raise ValueError(f"invalid protocol operation name: {name!r}")
    if len({ident(name) for name in names}) != len(names):
        raise ValueError("operation names collide after code generation")
    context_field_names = set(context["fields"])
    main_status_names = {item["name"] for item in spec["main"].get("statuses", [])}
    main_context = spec["main"].get("errorContextByStatus", {})
    if set(main_context) - main_status_names:
        raise ValueError("main errorContextByStatus names an unknown status")
    if any(not isinstance(fields, list) or len(fields) > context["maxEntries"] or
           any(field not in context_field_names for field in fields) for fields in main_context.values()):
        raise ValueError("errorContextByStatus contains an invalid field list")

    statuses = spec["main"].get("statuses", [])
    status_names = [entry["name"] for entry in statuses]
    status_values = [entry["internal"] for entry in statuses]
    if not statuses or len(status_names) != len(set(status_names)) or len(status_values) != len(set(status_values)):
        raise ValueError("main status names and internal values must be unique")
    if any(not isinstance(value, int) or not 0 <= value <= 255 for value in status_values):
        raise ValueError("main internal statuses must be byte values")

    main = spec["main"]
    record = main["record"]
    if not 1 <= record.get("pendingHandshakeMaxSeconds", 0) < record.get("sessionMaxSeconds", 0):
        raise ValueError("pending handshakes must expire before established transport sessions")
    command_envelope_overhead = 1 + (8 + 1) + (10 + 9) + 5 + 1 + 8 + 3
    response_envelope_overhead = 1 + (8 + 1) + (10 + 9) + (7 + 3) + 7 + 3
    forward = main.get("ctapForward", {})
    fragments = main["fragmentation"]
    if (fragments["fields"] != ["messageId", "fragmentIndex", "fragmentCount", "totalBytes", "offsetBytes"] or
            fragments["headerBytes"] != 20 or fragments["recordHeadroomBytes"] != 32 or
            fragments["maxRequestBytes"] > fragments["assemblyBudgetBytes"] or
            fragments["maxAssemblies"] != 1 or
            not 0 < fragments["idleTimeoutMs"] <= fragments["messageTimeoutMs"]):
        raise ValueError("invalid main fragmentation budget")
    for operation in main["operations"]:
        request_max = operation.get("requestMaxBytes", fragments["defaultRequestBytes"])
        response_max = operation.get("responseMaxBytes", fragments["defaultResponseBytes"])
        if (not isinstance(request_max, int) or not isinstance(response_max, int) or
                request_max < 1 or response_max < 1 or
                request_max > fragments["maxRequestBytes"] or
                response_max > fragments["maxResponseBytes"] or
                request_max > fragments["assemblyBudgetBytes"] or
                response_max > fragments["assemblyBudgetBytes"]):
            raise ValueError(f"{operation['name']} has an invalid logical message budget")
    item_budgets = fragments.get("itemMessageBudgets", {})
    if set(item_budgets) != {"login", "creditCard", "secureNote"}:
        raise ValueError("item message budgets must cover Login, CreditCard and SecureNote")
    # Same CBOR fields map. Detail adds ID, kind, schema and uint32 revision
    # (18 + 2 + 2 + 6 bytes). Backup wraps it in [id, fields] (1 + 17 bytes).
    # Update envelope and args including ID, revision, identity, view and management tokens.
    update_overhead = 34 + 1 + 2 + 18 + 6 + 1 + 19 + 19 + 36
    # private_dispatch reserves 64 bytes before the single-range result.
    read_overhead = 64 + 1 + 18 + 6 + 4 + 2 + 1 + 2 + 4
    for name, budget in item_budgets.items():
        if (budget.get("kind") not in (1, 2, 3) or budget.get("recordMaxBytes", 0) < 1 or
                budget.get("backupEntryMaxBytes", 0) <= 18 or
                budget.get("detailMaxBytes") != budget["backupEntryMaxBytes"] - 18 + 28 or
                budget.get("saveRequestMaxBytes", 0) < budget["detailMaxBytes"] - 28 + update_overhead or
                budget.get("readResponseMaxBytes", 0) < budget["detailMaxBytes"] + read_overhead or
                budget["saveRequestMaxBytes"] > fragments["assemblyBudgetBytes"] or
                budget["readResponseMaxBytes"] > fragments["assemblyBudgetBytes"]):
            raise ValueError(f"{name} has an invalid save/read message budget")
    if (forward.get("maxRequestBytes") != 2048 or forward.get("maxResponseBytes") != 2048 or
            forward["maxRequestBytes"] + command_envelope_overhead > fragments["maxRequestBytes"] or
            forward["maxResponseBytes"] + response_envelope_overhead > fragments["maxResponseBytes"] or
            forward.get("responseEnvelopeFixedBytesAtMaximum") != response_envelope_overhead or
            forward.get("allowedCommandBytes") != [1, 2, 4, 6, 8, 10]):
        raise ValueError("ctap.forward byte limits do not fit the logical message budget")
    implemented = {entry["name"] for entry in main["operations"] if entry.get("handler") != "reserved"}
    contracts = main.get("operationContracts", {})
    argument_schemas = main.get("argumentSchemas", {})
    result_schemas = main.get("resultSchemas", {})
    authorization_states = main.get("authorizationStates", {})
    if set(contracts) != implemented:
        raise ValueError("every implemented main operation must have exactly one operation contract")
    for name, contract in contracts.items():
        if contract.get("argsSchema") not in argument_schemas:
            raise ValueError(f"{name} references an unknown argument schema")
        if contract.get("resultSchema") not in result_schemas:
            raise ValueError(f"{name} references an unknown result schema")
        if not isinstance(contract.get("outcomeMayBeUnknownOnTransportFailure"), bool):
            raise ValueError(f"{name} must declare transport-failure outcome semantics")
    routed_handlers = {
        "manage", "viewOpen", "viewClose", "vaultLock",
        "passkeyCatalog", "clientPinAgreement", "pinOpenEntry", "pinLogin", "pinSet", "pinChange",
        "pinResumeToken", "pinConfirmPoll", "pinConfirmCancel", "pinConfirmContinue", "pinConfirmLogin",
    }
    for operation in main["operations"]:
        if operation.get("handler") != "reserved" and operation["auth"] not in authorization_states:
            raise ValueError(f"{operation['name']} references an undefined authorization state")
        if operation.get("handler") != "reserved" and (operation["handler"] in routed_handlers or operation["handler"] == "hello") and "internalRoute" not in operation:
            raise ValueError(f"{operation['name']} must declare its internal route in the manifest")
    if next(op for op in main["operations"] if op["name"] == "passkey.catalog").get("internalRoute") != 64:
        raise ValueError("passkey.catalog must declare CTAP route 0x40")



def validate_vectors(vectors: dict, spec: dict) -> None:
    if vectors.get("schemaVersion") != 1:
        raise ValueError("protocol vectors must use schemaVersion 1")
    logical = vectors.get("logicalFragmentHeaders", [])
    if not logical or len({item.get("name") for item in logical}) != len(logical):
        raise ValueError("logical fragment vectors must be named and unique")
    for item in logical:
        values = item.get("values", {})
        if list(values) != ["messageId", "fragmentIndex", "fragmentCount", "totalBytes", "offsetBytes"]:
            raise ValueError(f"invalid logical fragment vector fields: {item.get('name')}")
        if any(not isinstance(values[key], int) or values[key] < 0 or values[key] > 0xffffffff for key in values):
            raise ValueError(f"logical fragment vector out of uint32 range: {item.get('name')}")
        if values["messageId"] == 0 or values["fragmentCount"] == 0 or values["fragmentIndex"] >= values["fragmentCount"]:
            raise ValueError(f"invalid logical fragment vector sequencing: {item.get('name')}")
        if values["totalBytes"] == 0 or values["offsetBytes"] >= values["totalBytes"]:
            raise ValueError(f"invalid logical fragment vector bounds: {item.get('name')}")
        if len(bytes.fromhex(item.get("hex", ""))) != spec["common"]["logicalFragmentation"]["headerBytes"]:
            raise ValueError(f"logical fragment vector has the wrong encoded length: {item.get('name')}")
    envelopes = vectors.get("responseEnvelopes", [])
    if not envelopes or len({item.get("name") for item in envelopes}) != len(envelopes):
        raise ValueError("response envelope vectors must be named and unique")
    for item in envelopes:
        if item.get("result", "missing") is not None or item.get("status") == "ok":
            raise ValueError(f"response vectors must exercise a failed null-result envelope: {item.get('name')}")
        if item.get("version") != spec["main"]["record"].get("version"):
            raise ValueError(f"response envelope vector uses the wrong main wire version: {item.get('name')}")
        encoded = bytes.fromhex(item.get("hex", ""))
        if not encoded or len(encoded) > spec["common"]["responseEnvelope"]["errorContext"]["maxBytes"]:
            raise ValueError(f"response envelope vector exceeds its bounded test budget: {item.get('name')}")


def validate_firmware_status_codes(spec: dict) -> None:
    registry = (ROOT / "firmware/main/protocol/steadkey_status.h").read_text(encoding="utf-8")
    codes = dict(re.findall(r"\b(STEADKEY_PRIVATE_STATUS_\w+)\s*=\s*(0x[0-9a-fA-F]+|[0-9]+)\b", registry))
    expected = {ident(item["name"], "STEADKEY_PRIVATE_STATUS_"): item["internal"]
                for item in spec["main"]["statuses"]}
    if {name: int(value, 0) for name, value in codes.items()} != expected:
        raise ValueError("Private wire statuses in steadkey_status.h and steadkey-private.json disagree")


def c_transport_header(spec: dict) -> str:
    return "\n".join([
        "/* Generated by tools/generators/generate_steadkey_protocol.py; do not edit. */",
        "#pragma once",
        "",
        f"#define STEADKEY_PRIVATE_MAX_RECORD_BYTES {spec['maxRecordBytes']}",
        f"#define STEADKEY_PRIVATE_FRAME_HEADER_BYTES {spec['main']['transport']['frameHeaderBytes']}",
        "",
    ])


def c_header(spec: dict) -> str:
    section = spec["main"]
    guard = "MAIN_PROTOCOL_GENERATED_H"
    prefix = "STEADKEY_PRIVATE"
    out = [
        "/* Generated by tools/generators/generate_steadkey_protocol.py; do not edit. */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "#include <string.h>",
        '#include "steadkey_status.h"',
        '#include "protocol/private_carrier.generated.h"',
        "",
    ]
    ids = spec["nativeVaultIds"]
    for key, macro in (("layoutVersion", "LAYOUT_VERSION"),
                       ("itemBytes", "ITEM_ID_BYTES"),
                       ("residentPasskeyBytes", "PASSKEY_ID_BYTES"), ("lookupNameBytes", "LOOKUP_NAME_BYTES"),
                       ("totpHashPrefixBytes", "TOTP_PREFIX_BYTES"), ("alphabet", "ID_ALPHABET"),
                       ("totpPrefixAlphabet", "TOTP_PREFIX_ALPHABET")):
        out.append(f"#define STEADKEY_NATIVE_{macro} {json.dumps(ids[key])}")
    out.extend([
        "static inline int steadkey_native_id_valid(const uint8_t *bytes, size_t length, int passkey, int totp) {",
        "    if (!bytes || (passkey && totp) ||",
        "        length != (passkey ? STEADKEY_NATIVE_PASSKEY_ID_BYTES : STEADKEY_NATIVE_ITEM_ID_BYTES)) return 0;",
        "    for (size_t i = 0; i < length; i++) {",
        "        const char *alphabet = totp && i < STEADKEY_NATIVE_TOTP_PREFIX_BYTES ?",
        "            STEADKEY_NATIVE_TOTP_PREFIX_ALPHABET : STEADKEY_NATIVE_ID_ALPHABET;",
        "        if (!bytes[i] || !strchr(alphabet, bytes[i])) return 0;",
        "    }",
        "    return 1;",
        "}",
        "",
    ])
    common = spec["common"]
    context = common["responseEnvelope"]["errorContext"]
    logical = common["logicalFragmentation"]
    out.extend([
        f"#define {prefix}_ERROR_CONTEXT_MAX_ENTRIES {context['maxEntries']}",
        f"#define {prefix}_ERROR_CONTEXT_MAX_BYTES {context['maxBytes']}",
        f"#define {prefix}_LOGICAL_FRAGMENT_HEADER_BYTES {logical['headerBytes']}",
        f"#define {prefix}_LOGICAL_FRAGMENT_MAX_FRAGMENTS {logical['maxFragments']}",
        "",
    ])
    context_fields = list(common["responseEnvelope"]["errorContext"]["fields"].items())
    text_mask = 0
    for index, (_name, field) in enumerate(context_fields):
        if field.get("type") == "text":
            text_mask |= 1 << index
    out.append(f"#define {prefix}_ERROR_CONTEXT_TEXT_MASK 0x{text_mask:x}u")
    out.append("static inline uint16_t steadkey_private_error_context_field_bit(const uint8_t *name, size_t length)")
    out.append("{")
    out.append("    if (!name) return 0;")
    for index, (name, _field) in enumerate(context_fields):
        encoded = name.encode("ascii")
        out.append(f"    if (length == {len(encoded)} && memcmp(name, \"{name}\", {len(encoded)}) == 0) return (uint16_t)(1u << {index});")
    out.extend(["    return 0;", "}"])
    out.append("static inline size_t steadkey_private_error_context_field_max(uint16_t bit)")
    out.append("{")
    out.append("    switch (bit) {")
    for index, (_name, field) in enumerate(context_fields):
        if field.get("type") == "text":
            out.append(f"        case (uint16_t)(1u << {index}): return {field['maxBytes']};")
    out.extend(["        default: return 0;", "    }", "}"])
    out.append("static inline uint64_t steadkey_private_error_context_field_max_value(uint16_t bit)")
    out.append("{")
    out.append("    switch (bit) {")
    for index, (_name, field) in enumerate(context_fields):
        if field.get("type") == "uint":
            out.append(f"        case (uint16_t)(1u << {index}): return UINT64_C({field['max']});")
    out.extend(["        default: return 0;", "    }", "}"])
    out.append("static inline uint16_t steadkey_private_error_context_mask_for(const char *status)")
    out.append("{")
    out.append("    if (!status) return 0;")
    for status, fields in section.get("errorContextByStatus", {}).items():
        mask = sum(1 << next(index for index, (name, _field) in enumerate(context_fields) if name == field)
                   for field in fields)
        out.append(f"    if (!strcmp(status, \"{status}\")) return 0x{mask:x}u;")
    out.extend(["    return 0;", "}", ""])
    for key, value in section["fragmentation"].items():
        if isinstance(value, int):
            name = re.sub(r"(?<!^)(?=[A-Z])", "_", key).upper()
            out.append(f"#define {prefix}_FRAGMENT_{name} {value}")
    out.extend([
        f"#define {prefix}_VERSION {section['record']['version']}",
        f"#define {prefix}_MAX_PLAINTEXT_BYTES {spec['maxPlaintextBytes']}",
        f"#define {prefix}_MAX_CIPHERTEXT_BYTES {section['record']['maxCiphertextBytes']}",
        f"#define {prefix}_MAX_OPERATION_NAME_BYTES {section['record']['operationNameMaxBytes']}",
        f"#define {prefix}_TAG_BYTES {section['record']['tagBytes']}",
        f"#define {prefix}_SESSION_ID_BYTES {section['record']['sessionIdBytes']}",
        f"#define {prefix}_MAX_RECORDS_PER_DIRECTION {section['record']['maxRecordsPerDirection']}",
        f"#define {prefix}_SESSION_MAX_SECONDS {section['record']['sessionMaxSeconds']}",
        f"#define {prefix}_PENDING_HANDSHAKE_MAX_SECONDS {section['record']['pendingHandshakeMaxSeconds']}",
        f"#define {prefix}_CTAP_FORWARD_MAX_REQUEST_BYTES {section['ctapForward']['maxRequestBytes']}",
        f"#define {prefix}_CTAP_FORWARD_MAX_RESPONSE_BYTES {section['ctapForward']['maxResponseBytes']}",
        f"#define {prefix}_MAX_MESSAGE_BYTES {section['transport']['maxMessageBytes']}",
        f"#define {prefix}_SERVICE_UUID_INIT {uuid_initializer(section['serviceUuid'])}",
        f"#define {prefix}_REQUEST_UUID_INIT {uuid_initializer(section['requestCharacteristicUuid'])}",
        f"#define {prefix}_RESPONSE_UUID_INIT {uuid_initializer(section['responseCharacteristicUuid'])}",
        f"#define {prefix}_STATUS_UUID_INIT {uuid_initializer(section['statusCharacteristicUuid'])}",
        "",
    ])
    for operation in section["operations"]:
        out.append(f"#define {ident(operation['name'], prefix + '_OP_')} \"{operation['name']}\"")
        if "businessOperation" in operation:
            out.append(f"#define {ident(operation['name'], prefix + '_BUSINESS_')} {operation['businessOperation']}")
    out.extend([
        "",
        "typedef struct {",
        "    const char *name;",
        "    const char *handler;",
        "    int16_t business_operation;",
        "    int16_t internal_route;",
        "    int16_t subcommand;",
        "    uint32_t request_max_bytes;",
        "    uint32_t response_max_bytes;",
        "} steadkey_private_operation_definition;",
        "static const steadkey_private_operation_definition steadkey_private_operations[] = {",
    ])
    for operation in section["operations"]:
        out.append(
            f"    {{\"{operation['name']}\", \"{operation['handler']}\", "
            f"{operation.get('businessOperation', -1)}, {operation.get('internalRoute', -1)}, "
            f"{operation.get('subcommand', -1)}, "
            f"{operation.get('requestMaxBytes', section['fragmentation'].get('defaultRequestBytes', 0))}, "
            f"{operation.get('responseMaxBytes', section['fragmentation'].get('defaultResponseBytes', 0))}}},"
        )
    out.extend([
        "};",
        "static inline const steadkey_private_operation_definition *steadkey_private_operation_find(const uint8_t *name, size_t length)",
        "{",
        "    for (size_t i = 0; i < sizeof(steadkey_private_operations) / sizeof(steadkey_private_operations[0]); i++) {",
        "        const char *candidate = steadkey_private_operations[i].name;",
        "        size_t candidate_length = strlen(candidate);",
        "        if (length == candidate_length && memcmp(name, candidate, length) == 0) return &steadkey_private_operations[i];",
        "    }",
        "    return NULL;",
        "}",
    ])
    out.extend([
        "typedef struct { uint8_t kind; uint32_t record_max_bytes, detail_max_bytes, backup_entry_max_bytes, save_request_max_bytes, read_response_max_bytes; } steadkey_private_item_message_budget;",
        "static const steadkey_private_item_message_budget steadkey_private_item_message_budgets[] = {",
    ])
    for budget in section["fragmentation"].get("itemMessageBudgets", {}).values():
        out.append(f"    {{{budget['kind']}, {budget['recordMaxBytes']}, {budget['detailMaxBytes']}, {budget['backupEntryMaxBytes']}, {budget['saveRequestMaxBytes']}, {budget['readResponseMaxBytes']}}},")
    out.extend([
        "};",
        "static inline const steadkey_private_item_message_budget *steadkey_private_item_message_budget_for(uint8_t kind)",
        "{",
        "    for (size_t i = 0; i < sizeof(steadkey_private_item_message_budgets) / sizeof(steadkey_private_item_message_budgets[0]); i++)",
        "        if (steadkey_private_item_message_budgets[i].kind == kind) return &steadkey_private_item_message_budgets[i];",
        "    return NULL;",
        "}",
    ])
    out.append("typedef struct { uint8_t value; const char *name; } steadkey_private_status_name;")
    out.append("static const steadkey_private_status_name steadkey_private_status_names[] = {")
    for status in section["statuses"]:
        symbol = ident(status["name"], prefix + "_STATUS_")
        out.append(f'    {{{symbol}, "{status["name"]}"}},')
    out.extend([
        "};",
        "static inline const char *steadkey_private_status_name_for(uint8_t value)",
        "{",
        "    for (size_t i = 0; i < sizeof(steadkey_private_status_names) / sizeof(steadkey_private_status_names[0]); i++)",
        "        if (steadkey_private_status_names[i].value == value) return steadkey_private_status_names[i].name;",
        "    return \"other\";",
        "}",
    ])
    out.extend([f"#endif /* {guard} */", ""])
    return "\n".join(out)


def js_module(spec: dict) -> str:
    main = spec["main"]
    out = ["// Generated by tools/generators/generate_steadkey_protocol.py; do not edit."]
    out.append("export const SteadKeyNativeVaultIds = Object.freeze(" + json.dumps(spec["nativeVaultIds"]) + ");")
    out.extend([
        "export function isSteadKeyNativeId(bytes, kind = \"item\") {",
        "    const p = SteadKeyNativeVaultIds;",
        "    if (!(bytes instanceof Uint8Array) || ![\"item\", \"passkey\", \"totp\"].includes(kind) ||",
        "        bytes.length !== (kind === \"passkey\" ? p.residentPasskeyBytes : p.itemBytes)) return false;",
        "    return bytes.every((c, i) => (kind === \"totp\" && i < p.totpHashPrefixBytes ?",
        "        p.totpPrefixAlphabet : p.alphabet).includes(String.fromCharCode(c)));",
        "}",
    ])
    out.append("export const SteadKeyResponseEnvelope = Object.freeze(" + json.dumps(spec["common"]["responseEnvelope"]) + ");")
    out.append("export const SteadKeyLogicalFragmentation = Object.freeze(" + json.dumps(spec["common"]["logicalFragmentation"]) + ");")
    out.append("export const SteadKeyPrivateErrorContextByStatus = Object.freeze(" + json.dumps(main.get("errorContextByStatus", {})) + ");")
    out.append(f"export const STEADKEY_PRIVATE_VERSION = {main['record']['version']};")
    out.append("export const SteadKeyFragments = Object.freeze(" + json.dumps(main["fragmentation"]) + ");")
    out.append(f"export const STEADKEY_PRIVATE_MAX_PLAINTEXT_BYTES = {spec['maxPlaintextBytes']};")
    out.append(f"export const STEADKEY_PRIVATE_MAX_RECORD_BYTES = {spec['maxRecordBytes']};")
    out.append(f"export const STEADKEY_PRIVATE_MAX_RECORDS_PER_DIRECTION = {main['record']['maxRecordsPerDirection']};")
    out.append(f"export const STEADKEY_PRIVATE_SESSION_MAX_SECONDS = {main['record']['sessionMaxSeconds']};")
    out.append(f"export const STEADKEY_PRIVATE_PENDING_HANDSHAKE_MAX_SECONDS = {main['record']['pendingHandshakeMaxSeconds']};")
    out.append(f"export const STEADKEY_PRIVATE_CTAP_FORWARD_MAX_REQUEST_BYTES = {main['ctapForward']['maxRequestBytes']};")
    out.append(f"export const STEADKEY_PRIVATE_CTAP_FORWARD_MAX_RESPONSE_BYTES = {main['ctapForward']['maxResponseBytes']};")
    out.append(f"export const STEADKEY_PRIVATE_FRAME_HEADER_BYTES = {main['transport']['frameHeaderBytes']};")
    out.append("export const SteadKeyPrivateUuids = Object.freeze(" + json.dumps({
        "service": main["serviceUuid"], "request": main["requestCharacteristicUuid"],
        "response": main["responseCharacteristicUuid"], "status": main["statusCharacteristicUuid"],
    }) + ");")
    out.append("export const SteadKeyOp = Object.freeze({")
    for item in main["operations"]:
        out.append(f"    {ident(item['name']).lower()}: {json.dumps(item['name'])},")
    out.append("});")
    out.append("export const SteadKeyOperationContract = Object.freeze(" + json.dumps(main["operationContracts"]) + ");")
    out.append("export const SteadKeyOperationBudget = Object.freeze(" + json.dumps({
        item["name"]: {
            "requestMaxBytes": item.get("requestMaxBytes", main["fragmentation"]["defaultRequestBytes"]),
            "responseMaxBytes": item.get("responseMaxBytes", main["fragmentation"]["defaultResponseBytes"]),
        } for item in main["operations"]
    }) + ");")
    out.append("export const SteadKeyItemMessageBudgets = Object.freeze(" + json.dumps(main["fragmentation"]["itemMessageBudgets"]) + ");")
    out.append("export const SteadKeyStatus = Object.freeze({")
    for item in main["statuses"]:
        out.append(f"    {ident(item['name']).lower()}: {json.dumps(item['name'])},")
    out.append("});")
    out.append("export const SteadKeyBusinessOperation = Object.freeze({")
    for item in main["operations"]:
        if "businessOperation" in item:
            out.append(f"    {item['businessOperation']}: {json.dumps(item['name'])},")
    out.append("});")
    out.append("export const SteadKeyPinOperation = Object.freeze({")
    for item in main["operations"]:
        if item.get("internalRoute") in (65, 67) and "subcommand" in item:
            out.append(f"    {item['subcommand']}: {json.dumps(item['name'])},")
    out.append("});")
    out.append("export const STEADKEY_STATUS_CODE = Object.freeze({")
    for item in main["statuses"]:
        out.append(f"    {item['name']}: {item['internal']},")
    out.append("});")
    out.append("")
    return "\n".join(out)


def swift_file(spec: dict) -> str:
    main = spec["main"]
    out = ["// Generated by tools/generators/generate_steadkey_protocol.py; do not edit.", "import Foundation", ""]
    out.append("enum SteadKeyPrivateProtocol {")
    ids = spec["nativeVaultIds"]
    for key, value in ids.items():
        out.append(f"    static let nativeVault{key[0].upper() + key[1:]} = {json.dumps(value)}")
    out.extend([
        "    enum NativeIDKind { case item, passkey, totp }",
        "    static func isNativeVaultID(_ data: Data, kind: NativeIDKind = .item) -> Bool {",
        "        guard data.count == (kind == .passkey ? nativeVaultResidentPasskeyBytes : nativeVaultItemBytes) else { return false }",
        "        return data.enumerated().allSatisfy { i, c in",
        "            let alphabet = kind == .totp && i < nativeVaultTotpHashPrefixBytes ? nativeVaultTotpPrefixAlphabet : nativeVaultAlphabet",
        "            return alphabet.utf8.contains(c)",
        "        }",
        "    }",
    ])
    out.append("    static let responseEnvelope = " + swift_dict({
        "fields": ",".join(spec["common"]["responseEnvelope"]["fields"]),
        "resultOnError": spec["common"]["responseEnvelope"]["resultOnError"],
        "errorContextMaxBytes": str(spec["common"]["responseEnvelope"]["errorContext"]["maxBytes"]),
    }))
    out.append("    static let privateErrorContextByStatus: [String: [String]] = " + swift_array_dict(main.get("errorContextByStatus", {})))
    out.append("    static let logicalFragmentHeaderBytes = " + str(spec["common"]["logicalFragmentation"]["headerBytes"]))
    out.append("    static let logicalFragmentMaxFragments = " + str(spec["common"]["logicalFragmentation"]["maxFragments"]))
    out.append(f"    static let version = {spec['main']['record']['version']}")
    for key, value in spec["main"]["fragmentation"].items():
        if isinstance(value, int):
            out.append(f"    static let fragment{key[0].upper() + key[1:]} = {value}")
    out.append(f"    static let maxPlaintextBytes = {spec['maxPlaintextBytes']}")
    out.append(f"    static let maxRecordBytes = {spec['maxRecordBytes']}")
    out.append(f"    static let maxRecordsPerDirection = {spec['main']['record']['maxRecordsPerDirection']}")
    out.append(f"    static let sessionMaxSeconds = {spec['main']['record']['sessionMaxSeconds']}")
    out.append(f"    static let pendingHandshakeMaxSeconds = {spec['main']['record']['pendingHandshakeMaxSeconds']}")
    out.append(f"    static let ctapForwardMaxRequestBytes = {spec['main']['ctapForward']['maxRequestBytes']}")
    out.append(f"    static let ctapForwardMaxResponseBytes = {spec['main']['ctapForward']['maxResponseBytes']}")
    out.append(f"    static let frameHeaderBytes = {spec['main']['transport']['frameHeaderBytes']}")
    out.append("    static let uuids: [String: String] = " + swift_dict({
        "service": spec["main"]["serviceUuid"], "request": spec["main"]["requestCharacteristicUuid"],
        "response": spec["main"]["responseCharacteristicUuid"], "status": spec["main"]["statusCharacteristicUuid"],
    }))
    out.append("    static let operationBudgets: [String: (requestMaxBytes: Int, responseMaxBytes: Int)] = [")
    for item in spec["main"]["operations"]:
        request_max = item.get("requestMaxBytes", spec["main"]["fragmentation"]["defaultRequestBytes"])
        response_max = item.get("responseMaxBytes", spec["main"]["fragmentation"]["defaultResponseBytes"])
        out.append(f'        "{item["name"]}": (requestMaxBytes: {request_max}, responseMaxBytes: {response_max}),')
    out.append("    ]")
    out.append("    static let itemMessageBudgets: [String: (kind: Int, recordMaxBytes: Int, detailMaxBytes: Int, backupEntryMaxBytes: Int, saveRequestMaxBytes: Int, readResponseMaxBytes: Int)] = [")
    for name, budget in spec["main"]["fragmentation"]["itemMessageBudgets"].items():
        out.append(f'        "{name}": (kind: {budget["kind"]}, recordMaxBytes: {budget["recordMaxBytes"]}, detailMaxBytes: {budget["detailMaxBytes"]}, backupEntryMaxBytes: {budget["backupEntryMaxBytes"]}, saveRequestMaxBytes: {budget["saveRequestMaxBytes"]}, readResponseMaxBytes: {budget["readResponseMaxBytes"]}),')
    out.append("    ]")
    out.append("    enum Operation: String {")
    for item in spec["main"]["operations"]:
        out.append(f"        case {ident(item['name']).lower()} = \"{item['name']}\"")
    out.append("    }")
    out.append("    enum Status: String {")
    for item in spec["main"]["statuses"]:
        out.append(f"        case {ident(item['name']).lower()} = \"{item['name']}\"")
    out.append("    }")
    out.extend(["}", ""])
    return "\n".join(out)


def swift_dict(value: dict[str, str]) -> str:
    fields = ", ".join(f'"{key}": "{item}"' for key, item in value.items())
    return f"[{fields}]"


def swift_array_dict(value: dict[str, list[str]]) -> str:
    fields = ", ".join(f'"{key}": [{", ".join(json.dumps(item) for item in items)}]' for key, items in value.items())
    return f"[{fields}]"


def python_module(spec: dict) -> str:
    out = ["# Generated by tools/generators/generate_steadkey_protocol.py; do not edit."]
    out.append("NATIVE_VAULT_IDS = " + repr(spec["nativeVaultIds"]))
    out.extend([
        "def is_native_vault_id(data, kind=\"item\"):",
        "    p = NATIVE_VAULT_IDS",
        "    if kind not in (\"item\", \"passkey\", \"totp\") or not isinstance(data, (bytes, bytearray)):",
        "        return False",
        "    length = p[\"residentPasskeyBytes\"] if kind == \"passkey\" else p[\"itemBytes\"]",
        "    return len(data) == length and all(",
        "        ch in (p[\"totpPrefixAlphabet\"] if kind == \"totp\" and i < p[\"totpHashPrefixBytes\"] else p[\"alphabet\"]).encode(\"ascii\")",
        "        for i, ch in enumerate(data))",
        "",
    ])
    out.append("RESPONSE_ENVELOPE = " + repr(spec["common"]["responseEnvelope"]))
    out.append("LOGICAL_FRAGMENTATION = " + repr(spec["common"]["logicalFragmentation"]))
    out.append("PRIVATE_ERROR_CONTEXT_BY_STATUS = " + repr(spec["main"].get("errorContextByStatus", {})))
    out.append(f"PROTOCOL_VERSION = {spec['protocolVersion']}")
    out.append(f"MAX_PLAINTEXT_BYTES = {spec['maxPlaintextBytes']}")
    out.append(f"MAX_RECORD_BYTES = {spec['maxRecordBytes']}")
    main = spec["main"]
    out.append(f"MAIN_PROTOCOL_VERSION = {main['record']['version']}")
    out.append("MAIN_FRAGMENTS = " + repr(main["fragmentation"]))
    out.append(f"MAIN_MAX_RECORDS_PER_DIRECTION = {main['record']['maxRecordsPerDirection']}")
    out.append(f"MAIN_SESSION_MAX_SECONDS = {main['record']['sessionMaxSeconds']}")
    out.append(f"MAIN_PENDING_HANDSHAKE_MAX_SECONDS = {main['record']['pendingHandshakeMaxSeconds']}")
    out.append(f"MAIN_CTAP_FORWARD_MAX_REQUEST_BYTES = {main['ctapForward']['maxRequestBytes']}")
    out.append(f"MAIN_CTAP_FORWARD_MAX_RESPONSE_BYTES = {main['ctapForward']['maxResponseBytes']}")
    out.append("MAIN_OPERATION_CONTRACTS = " + repr(main["operationContracts"]))
    out.append("MAIN_OPERATION_BUDGETS = " + repr({
        item["name"]: {
            "requestMaxBytes": item.get("requestMaxBytes", main["fragmentation"]["defaultRequestBytes"]),
            "responseMaxBytes": item.get("responseMaxBytes", main["fragmentation"]["defaultResponseBytes"]),
        } for item in main["operations"]
    }))
    out.append("MAIN_ITEM_MESSAGE_BUDGETS = " + repr(main["fragmentation"]["itemMessageBudgets"]))
    out.append(f"MAIN_TRANSPORT_FRAME_HEADER_BYTES = {main['transport']['frameHeaderBytes']}")
    out.append("MAIN_UUIDS = " + repr({
        "service": main["serviceUuid"], "request": main["requestCharacteristicUuid"],
        "response": main["responseCharacteristicUuid"], "status": main["statusCharacteristicUuid"],
    }))
    out.append("MAIN_OP = {")
    for item in spec["main"]["operations"]:
        out.append(f"    {item['name']!r}: {item['name']!r},")
    out.append("}")
    out.append("STATUS = {")
    for item in spec["main"]["statuses"]:
        out.append(f"    {item['internal']}: {item['name']!r},")
    out.append("}")
    out.append("STATUS_CODE = {")
    for item in spec["main"]["statuses"]:
        out.append(f"    {item['name']!r}: {item['internal']},")
    out.append("}")
    out.append("MAIN_BUSINESS_OPERATION = {")
    for item in spec["main"]["operations"]:
        if "businessOperation" in item:
            out.append(f"    {item['businessOperation']}: {item['name']!r},")
    out.append("}")
    out.append("MAIN_PIN_SUBCOMMAND = {")
    for item in spec["main"]["operations"]:
        if item.get("internalRoute") in (65, 67) and "subcommand" in item:
            out.append(f"    {item['subcommand']}: {item['name']!r},")
    out.append("}")
    out.append("")
    return "\n".join(out)


def item_limits_header() -> str:
    schema = json.loads((ROOT / "protocol/steadkey-vault-items.json").read_text(), object_pairs_hook=unique_object)
    rows = []
    attributes = ("maxBytes", "maxItems", "minimum", "maximum", "exactBytes", "minBytes", "value")

    def visit(kind, name, field):
        limits = {key: field[key] for key in attributes if key in field}
        if "enum" in field:
            limits["maximum"] = max(schema["enums"][field["enum"]].values())
        if limits:
            rows.append((kind, name, limits))
        for child, value in field.get("fields", {}).items():
            visit(kind, name + "." + child, value)
        if "element" in field:
            visit(kind, name + ".item", field["element"])

    for name, field in schema["header"]["fields"].items():
        visit(0, name, field)
    for entry in schema["kinds"].values():
        for name, field in entry["fields"].items():
            visit(entry["value"], name, field)
    out = ["/* Generated from protocol/steadkey-vault-items.json; do not edit. */", "#pragma once",
           "#include <stdint.h>",
           "typedef struct { uint8_t kind, mask; const char *name; uint32_t limits[7]; } steadkey_item_field_limit;",
           "static const steadkey_item_field_limit steadkey_item_field_limits[] = {"]
    for kind, name, limits in rows:
        mask = sum(1 << index for index, key in enumerate(attributes) if key in limits)
        values = ", ".join(str(limits.get(key, 0)) for key in attributes)
        out.append(f"    {{{kind}, {mask}, {json.dumps(name)}, {{{values}}}}},")
    out.extend(["};", ""])
    return "\n".join(out)


def outputs(spec: dict) -> dict[Path, str]:
    bindings = {
        ROOT / "firmware/main/protocol/steadkey_private_protocol.generated.h": c_header(spec),
        ROOT / "firmware/main/protocol/private_carrier.generated.h": c_transport_header(spec),
        ROOT / "web/steadkey_protocol.generated.js": js_module(spec),
        ROOT / "tools/regression/steadkey_protocol_generated.py": python_module(spec),
        ROOT / "firmware/main/protocol/vault_item_limits.generated.h": item_limits_header(),
    }
    if (ROOT / "mac/Sources/SteadKey").is_dir():
        bindings[ROOT / "mac/Sources/SteadKey/SteadKeyPrivateProtocol.generated.swift"] = swift_file(spec)
    return bindings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="fail if a generated binding is stale")
    args = parser.parse_args()
    try:
        spec = json.loads(SOURCE.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        vectors = json.loads(VECTOR_SOURCE.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        validate(spec)
        validate_firmware_status_codes(spec)
        validate_vectors(vectors, spec)
        generated = outputs(spec)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"protocol definition error: {error}", file=sys.stderr)
        return 2

    stale = []
    for path, content in generated.items():
        if path.exists() and path.read_text(encoding="utf-8") == content:
            continue
        if args.check:
            stale.append(path.relative_to(ROOT).as_posix())
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            print(f"generated {path.relative_to(ROOT).as_posix()}")
    if stale:
        print("stale generated protocol bindings:", *stale, sep="\n  ", file=sys.stderr)
        return 1
    if args.check:
        print("generated protocol bindings are current")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
