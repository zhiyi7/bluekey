#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["bleak>=1,<3", "cbor2>=5,<7", "cryptography>=44,<49", "pyserial>=3.5,<4"]
# ///
"""Exercise SteadKey Login, CreditCard and SecureNote management on a real board.

This is deliberately a board-side client, independent of the Web and macOS
frontends.  It uses synthetic records, removes records created by this script,
and never prints record bodies, PINs, tokens, keys or device identifiers.
"""

import argparse
import asyncio
import hashlib
import os
import time
from contextlib import asynccontextmanager

import cbor2
from bleak import BleakClient

import steadkey_ble_regression as ble


Board = ble.Board
BoardButtons = ble.BoardButtons
StatusError = ble.StatusError
STATUS_CODE = ble.STATUS_CODE
verify = ble.verify

NAME = "SteadKey"
DEFAULT_PIN = b"1111"
TEST_PREFIX = "[steadkey-board-item-test]"
MAX_CURSOR = (1 << 64) - 1
NOTE_BODY_MAX_BYTES = 16 * 1024
MANUAL_MANAGEMENT_WAIT_SECONDS = 60


async def reset_main(buttons):
    """Close any old link and wait for the existing main application."""
    buttons.clear_log()
    await asyncio.to_thread(buttons._reset)
    await buttons.wait_log(b"BLE host synchronized")


async def find_board(peer_id=None):
    return await ble.discover_existing_peer(NAME, peer_id)


def verify_relay_uuids(client):
    service = client.services.get_service(ble.MAIN_UUIDS["service"])
    verify(service is not None, "Current SteadKey private service is absent; no legacy fallback")
    available = {characteristic.uuid.lower() for characteristic in service.characteristics}
    verify(all(ble.MAIN_UUIDS[key].lower() in available for key in ("request", "response", "status")),
           "Current SteadKey private characteristics are absent")


async def open_physical_pin_entry(board, buttons):
    """After the bonded relay handshake, ask once and wait for admission."""
    await buttons.open_management()
    deadline = time.monotonic() + MANUAL_MANAGEMENT_WAIT_SECONDS
    while True:
        try:
            await board.open_pin_entry()
            return
        except StatusError as error:
            # The link and handshake remain usable outside the physical
            # window. Only a fresh ticket proves the gesture succeeded.
            if error.code != STATUS_CODE["managementExpired"] or time.monotonic() >= deadline:
                raise
        await asyncio.sleep(0.75)


@asynccontextmanager
async def management_session(buttons, pin, peer_id=None, *, initialize_pin=False):
    manual_known_peer = bool(peer_id and getattr(buttons, "manual", False))
    if manual_known_peer:
        # The bonded FIDO advertisement identifies the same device before the
        # window opens. Relay readiness depends on encryption + subscription,
        # not the management window. Connect first so discovery cannot spend
        # the limited physical window; never initiate pairing here.
        device = await ble.discover_existing_peer(NAME, peer_id, ble.FIDO_SERVICE)
    else:
        await buttons.open_management()
        device = await find_board(peer_id)
    async with BleakClient(device, timeout=20) as client:
        verify_relay_uuids(client)
        board = Board(client, buttons)
        await board.connect_protocols()
        if manual_known_peer:
            await open_physical_pin_entry(board, buttons)
        try:
            await board.pin(0x43, pin=pin)
        except StatusError as error:
            if error.code != STATUS_CODE["pinNotSet"] or not initialize_pin:
                raise
            # A freshly cleared test board has no PIN. Set the synthetic test
            # PIN through the normal physical-confirmation path, then reopen
            # the management grant for the actual item checks.
            await board.set_or_change_pin(pin)
            await board.pin(0x43, pin=pin)
        yield board, device.address


def fields(kind, title, run_id, note_bytes=2200):
    """Return canonical CBOR business fields, without board-owned record metadata."""
    if kind == 1:
        base = "https://items.test.example/" + run_id + "/"
        values = {
            5: title,
            10: "u" * 1024,
            11: "p" * 1024,
            12: [{1: 0, 2: base + str(index) + "t" * (2048 - len(base) - 1), 4: 1}
                 for index in range(2)] + [{1: 0, 2: base + "2", 4: 1}],
            13: "L" * 1024,
            15: [],
            16: [],
        }
        for reference_length in range(len(base) + 1, 2049):
            values[12][2][2] = base + "t" * (reference_length - len(base))
            encoded_record = cbor2.dumps({1: bytes(16), 2: 1, 3: 1, 4: 1, **values}, canonical=True)
            if len(encoded_record) == 8192:
                return cbor2.dumps(values, canonical=True)
        raise AssertionError("Login test fields cannot fill the 8 KiB encoded record limit")
    if kind == 2:
        return cbor2.dumps({
            5: title,
            20: "C" * 128,
            21: "N" * 32,
            22: "4" * 24,
            23: {1: 2036, 2: 12},
            24: "1" * 6,
            25: "I" * 128,
            26: "C" * 1024,
        }, canonical=True)
    if kind == 3:
        prefix = "SteadKey SecureNote board test " + run_id + " "
        # Distinct blocks let byte-for-byte checks detect reordering even in the note body.
        tail = max(0, note_bytes - len(prefix))
        pattern = hashlib.shake_256((run_id + title).encode()).hexdigest((tail + 1) // 2)
        note = prefix[:note_bytes] + pattern[:tail]
        return cbor2.dumps({5: title, 30: 0, 31: note}, canonical=True)
    raise AssertionError(f"unsupported kind {kind}")


async def item_command(board, operation, args):
    return await board.command("relay", operation, args)


async def open_view(board, kind):
    result = await board.confirm_operation(0x42, {1: 41, 2: kind, 97: board.identity_token, 99: board.management})
    verify(isinstance(result, dict) and isinstance(result.get(1), bytes) and len(result[1]) == 16,
           f"kind {kind}: category view grant")
    return result[1]


async def close_view(board, kind, view):
    await item_command(board, "item.view.close", {2: kind, 97: board.identity_token, 98: view, 99: board.management})


async def list_items(board, kind, view):
    rows = []
    cursor = 0
    seen_cursors = {cursor}
    catalog = None
    while True:
        args = {2: kind, 10: cursor, 97: board.identity_token, 98: view, 99: board.management}
        if cursor:
            args[11] = catalog
        page = await item_command(board, "item.list", args)
        verify(isinstance(page, dict) and 10 in page and 11 in page, f"kind {kind}: list page")
        catalog = page[11]
        if 1 in page:
            row = page[1]
            verify(isinstance(row, dict) and isinstance(row.get(1), bytes) and len(row[1]) == 16,
                   f"kind {kind}: list row identity")
            rows.append(row)
        next_cursor = page[10]
        verify(type(next_cursor) is int and 0 <= next_cursor <= MAX_CURSOR and next_cursor not in seen_cursors,
               f"kind {kind}: catalog cursor does not repeat")
        seen_cursors.add(next_cursor)
        cursor = next_cursor
        if cursor == MAX_CURSOR:
            return rows, catalog


async def read_item(board, kind, view, row):
    item_id, revision = row[1], row[2]
    result = await item_command(board, "item.read", {
        2: kind, 3: item_id, 4: revision, 97: board.identity_token, 98: view, 99: board.management,
    })
    verify(isinstance(result, dict) and result.get(1) == item_id and result.get(2) == revision and
           isinstance(result.get(5), int) and isinstance(result.get(6), list),
           f"kind {kind}: complete read result")
    offset = 0
    chunks = []
    for item_range in result[6]:
        verify(isinstance(item_range, dict) and item_range.get(1) == offset and
               isinstance(item_range.get(2), bytes), f"kind {kind}: contiguous authenticated read range")
        chunks.append(item_range[2])
        offset += len(item_range[2])
    verify(offset == result[5], f"kind {kind}: complete read length")
    return b"".join(chunks)


async def upload(board, kind, title, run_id, *, item_id=None, expected=None, view=None,
                 note_bytes=2200, item_fields=None):
    encoded_fields = item_fields if item_fields is not None else fields(kind, title, run_id, note_bytes)
    business_fields = cbor2.loads(encoded_fields)
    args = {2: kind, 5: business_fields, 97: board.identity_token, 99: board.management}
    if item_id is not None:
        args[3] = item_id
        args[4] = expected
    if view is not None:
        args[98] = view
    result = await item_command(board, "item.save", args)
    verify(isinstance(result, dict) and isinstance(result.get(1), bytes) and len(result[1]) == 16 and
           isinstance(result.get(2), int) and result.get(3) is False, f"kind {kind}: single save result")
    assigned_id, revision = result[1], result[2]
    record = {1: assigned_id, 2: kind, 3: 1, 4: revision, **business_fields}
    encoded = cbor2.dumps(record, canonical=True)
    budget_name = {1: "login", 2: "creditCard", 3: "secureNote"}[kind]
    verify(len(encoded) <= ble.MAIN_ITEM_MESSAGE_BUDGETS[budget_name]["detailMaxBytes"],
           f"kind {kind}: canonical detail stays within its generated byte budget")
    return {"id": assigned_id, "revision": revision,
            "encoded": encoded, "fields": encoded_fields}


async def delete_item(board, kind, view, item_id, revision):
    result = await item_command(board, "item.delete", {
        2: kind, 3: item_id, 4: revision, 97: board.identity_token,
        98: view, 99: board.management,
    })
    verify(result.get(1) == item_id and result.get(2) == revision + 1 and result.get(3) is True,
           f"kind {kind}: delete result")


async def exercise_kind(board, kind, label, run_id, *, note_bytes=2200):
    view = await open_view(board, kind)
    record = None
    try:
        title = f"{TEST_PREFIX} {run_id} {label}"
        record = await upload(board, kind, title, run_id, view=None, note_bytes=note_bytes)
        rows, _ = await list_items(board, kind, view)
        row = next((candidate for candidate in rows if candidate[1] == record["id"]), None)
        verify(row is not None and row[2] == 1 and row[3] == kind and 4 not in row and
               isinstance(row.get(5), dict) and row[5].get(5) == title, f"kind {kind}: list created summary")
        verify(await read_item(board, kind, view, row) == record["encoded"], f"kind {kind}: read created body")

        edited_title = title + " edited"
        edited = await upload(board, kind, edited_title, run_id, item_id=record["id"],
                              expected=record["revision"], view=view, note_bytes=note_bytes)
        verify(edited["revision"] == 2, f"kind {kind}: edit revision")
        verify(await read_item(board, kind, view, {1: edited["id"], 2: edited["revision"]}) == edited["encoded"],
               f"kind {kind}: read edited body")

        rows, _ = await list_items(board, kind, view)
        edited_row = next((candidate for candidate in rows if candidate[1] == record["id"]), None)
        verify(edited_row is not None and edited_row[2] == 2 and edited_row[3] == kind and 4 not in edited_row and
               isinstance(edited_row.get(5), dict) and edited_row[5].get(5) == edited_title,
               f"kind {kind}: list edited summary")
        await delete_item(board, kind, view, edited_row[1], edited_row[2])
        rows, _ = await list_items(board, kind, view)
        verify(all(candidate[1] != record["id"] for candidate in rows), f"kind {kind}: deleted row absent")
        record = None
        print(f"PASS kind={label} create/list/full-read/edit/delete; encoded={len(edited['encoded'])} bytes",
              flush=True)
    finally:
        if record is not None:
            try:
                rows, _ = await list_items(board, kind, view)
                leftover = next((candidate for candidate in rows if candidate[1] == record["id"]), None)
                if leftover:
                    await delete_item(board, kind, view, leftover[1], leftover[2])
            except Exception:
                pass
        try:
            await close_view(board, kind, view)
        except Exception:
            pass


async def exercise_note_boundary(board, run_id):
    """Attempt the size boundary through the real management wire operation."""
    kind = 3
    view = await open_view(board, kind)
    record = None
    title = f"{TEST_PREFIX} {run_id} note size"

    def note_fields(length):
        body = "笔记" + "x" * (length - len("笔记".encode("utf-8")))
        verify(len(body.encode("utf-8")) == length and len(body) < length,
               "fixture distinguishes bytes from characters")
        return {5: title, 30: 0, 31: body}

    try:
        for length in (NOTE_BODY_MAX_BYTES - 1, NOTE_BODY_MAX_BYTES):
            update = ({"item_id": record["id"], "expected": record["revision"], "view": view}
                      if record is not None else {})
            record = await upload(board, kind, title, run_id,
                                  item_fields=cbor2.dumps(note_fields(length), canonical=True), **update)
            key = {1: record["id"], 2: record["revision"]}
            verify(await read_item(board, kind, view, key) == record["encoded"],
                   f"note body of {length} UTF-8 bytes remains unchanged")
        await ble.expect(STATUS_CODE["invalidArgument"], item_command(board, "item.save", {
            2: kind, 3: record["id"], 4: record["revision"], 5: note_fields(NOTE_BODY_MAX_BYTES + 1),
            97: board.identity_token, 98: view, 99: board.management,
        }))
        verify(await read_item(board, kind, view, key) == record["encoded"],
               "oversized update leaves the prior revision and body intact")
    finally:
        if record is not None:
            rows, _ = await list_items(board, kind, view)
            row = next((row for row in rows if row[1] == record["id"]), None)
            if row is not None:
                await delete_item(board, kind, view, row[1], row[2])
        await close_view(board, kind, view)
    print("PASS Note 16383/16384 UTF-8 bytes; 16385 rejected without changing the prior record", flush=True)


async def exercise_reconnect_and_restart(buttons, pin, run_id, peer_id):
    persistent = None
    async with management_session(buttons, pin, peer_id) as (board, peer_id):
        persistent = await upload(board, 1, f"{TEST_PREFIX} {run_id} reconnect", run_id)
        # Send all but the last transport fragment of one large business save.
        # The manager must never see or persist an incomplete logical message.
        title = f"{TEST_PREFIX} {run_id} interrupted"
        args = {2: 3, 5: cbor2.loads(fields(3, title, run_id, note_bytes=5000)),
                97: board.identity_token, 99: board.management}
        session = board.private_session
        plaintext = cbor2.dumps({"version": ble.MAIN_PROTOCOL_VERSION,
                                 "requestId": int.from_bytes(os.urandom(8), "big") or 1,
                                 "args": args}, canonical=True)
        message_id = session["txSequence"] + 1
        records = ble.seal_private_records("item.save", plaintext, message_id, session)
        verify(len(records) > 1, "interrupted save spans multiple transport records")
        for record in records[:-1]:
            await board.write_relay_record(record)
    # management_session closes the BLE link here; the old assembly is discarded.

    async with management_session(buttons, pin, peer_id) as (board, peer_id):
        note_view = await open_view(board, 3)
        try:
            note_rows, _ = await list_items(board, 3, note_view)
            verify(all(row.get(5, {}).get(5) != title for row in note_rows), "incomplete message did not create a note")
        finally:
            await close_view(board, 3, note_view)
        view = await open_view(board, 1)
        try:
            rows, _ = await list_items(board, 1, view)
            verify(any(row[1] == persistent["id"] for row in rows), "reconnect: saved entry remains in list")
            await delete_item(board, 1, view, persistent["id"], persistent["revision"])
        finally:
            try:
                await close_view(board, 1, view)
            except Exception:
                pass
    print("PASS reconnect lists the saved item", flush=True)


def endurance_plan():
    # Group by grant; each successful write is followed by ten full detail reads.
    # Put the 16 KiB sample last so it does not penalize every prior write.
    return (
        (1, [(True, None)] + [(False, None)] * 11),
        (2, [(True, None)] + [(False, None)] * 11),
        (3, [(True, 0)] + [(True, 96)] * 21 +
            [(False, n) for n in (2300, 4300, 6300, NOTE_BODY_MAX_BYTES)]),
    )


async def heap_sample(board):
    info = await board.command("relay", "device.info", {97: board.identity_token, 99: board.management})
    verify(all(type(info.get(key)) is int and info[key] > 0 for key in (14, 15, 16)),
           "device.info reports current and lowest free heap plus uptime")
    return info[14], info[15], info[16]


async def endurance_matrix(board, run_id):
    writes = reads = 0
    note_pairs = set()
    expected_notes = {0: 1, 2300: 2, 4300: 3, 6300: 4}
    first_heap = previous_heap = await heap_sample(board)
    cleanup_errors = 0
    for kind, plan in endurance_plan():
        view = await open_view(board, kind)
        owned = {}
        record = None
        try:
            for index, (create, size) in enumerate(plan):
                title = f"{TEST_PREFIX} {run_id} endurance {kind}.{index}"
                item_fields = (cbor2.dumps({5: title, 10: "user", 11: "test-password",
                                           12: [{1: 0, 2: "https://endurance.test/", 4: 1}],
                                           15: [], 16: []}, canonical=True)
                               if kind == 1 and index else None)
                kwargs = {} if create else {"item_id": record["id"], "expected": record["revision"], "view": view}
                record = await upload(board, kind, title, run_id, note_bytes=size if size is not None else 0,
                                      item_fields=item_fields, **kwargs)
                prior = owned.get(record["id"])
                owned[record["id"]] = record["revision"]
                verify(record["revision"] == (1 if create else prior + 1),
                       f"kind {kind}: write advances the correct revision")
                write_fragments = board.last_private_transfer[1]
                writes += 1
                for _ in range(10):
                    actual = await read_item(board, kind, view, {1: record["id"], 2: record["revision"]})
                    verify(actual == record["encoded"], f"kind {kind}: read matches exact canonical bytes")
                    read_fragments = board.last_private_transfer[2]
                    if kind == 3 and size in expected_notes:
                        want = expected_notes[size]
                        verify((write_fragments, read_fragments) == (want, want),
                               f"note {size}: expected {want} fragments in both directions, "
                               f"got {write_fragments}/{read_fragments}")
                        note_pairs.add(want)
                    if kind == 3 and size == NOTE_BODY_MAX_BYTES:
                        verify(write_fragments > 4 and read_fragments > 4,
                               "maximum note used long fragmented save and read")
                    reads += 1
                if writes % 10 == 0:
                    sample = await heap_sample(board)
                    verify(sample[2] >= previous_heap[2], "board uptime did not reset under load")
                    previous_heap = sample
                    print(f"PROGRESS writes={writes} reads={reads} heap={sample[0]}KiB low={sample[1]}KiB", flush=True)
            if kind == 3:
                rows, _ = await list_items(board, kind, view)
                observed = {row[1]: row[2] for row in rows if row[1] in owned}
                verify(len(owned) == 22 and observed == owned, "long note list contains all 22 exact revisions")
                verify(len({row[1] for row in rows}) == len(rows), "no duplicate rows in long list")
                print("PASS long list: 22 test notes, exact IDs and revisions, no duplicates", flush=True)
        finally:
            for item_id, revision in owned.items():
                try:
                    await delete_item(board, kind, view, item_id, revision)
                except Exception as error:
                    cleanup_errors += 1
                    print(f"CLEANUP FAILED kind={kind}: {type(error).__name__}; only test records may remain", flush=True)
            try:
                await close_view(board, kind, view)
            except Exception as error:
                cleanup_errors += 1
                print(f"CLEANUP FAILED closing category {kind}: {type(error).__name__}", flush=True)
    verify((writes, reads) == (50, 500) and note_pairs == {1, 2, 3, 4},
           "endurance coverage and exact fragment counts")
    verify(not cleanup_errors, "test record cleanup and grant closure")
    final_heap = await heap_sample(board)
    verify(final_heap[2] >= previous_heap[2], "board uptime did not reset during cleanup")
    print(f"PASS writes={writes} reads={reads}; exact bidirectional fragments={sorted(note_pairs)}; "
          f"free/min heap KiB before={first_heap[:2]} after cleanup={final_heap[:2]}", flush=True)


async def fill_notes(board, run_id, body_bytes):
    """Only for a disposable board. Fill the shared store; remove this run's rows only."""
    view = await open_view(board, 3)
    owned = []
    try:
        while True:
            title = f"{TEST_PREFIX} {run_id} fill {len(owned)}"
            try:
                record = await upload(board, 3, title, run_id, note_bytes=body_bytes)
            except StatusError as error:
                if error.code != STATUS_CODE["full"]:
                    raise
                verify(bool(owned), "The test must save at least one new note before full")
                print(f"PASS full: {len(owned)} new notes, {body_bytes} UTF-8 body bytes each", flush=True)
                break
            owned.append((record["id"], record["revision"]))
            if len(owned) % 100 == 0:
                print(f"PROGRESS {len(owned)} notes", flush=True)
    finally:
        failures = []
        try:
            for item, rev in reversed(owned):
                try:
                    await delete_item(board, 3, view, item, rev)
                except Exception as exc:
                    failures.append(exc)
        finally:
            await close_view(board, 3, view)
        if failures:
            raise ExceptionGroup("Some exact test IDs could not be cleaned", failures)


async def note_performance(board, run_id):
    view = await open_view(board, 3)
    record = None
    try:
        record = await upload(board, 3, f"{TEST_PREFIX} {run_id} performance", run_id,
                              note_bytes=NOTE_BODY_MAX_BYTES)
        row = {1: record["id"], 2: record["revision"]}
        started = time.monotonic()
        for _ in range(50):
            verify(await read_item(board, 3, view, row) == record["encoded"], "Performance read changed content")
        print(f"PASS note performance: 50 full reads in {time.monotonic() - started:.2f}s", flush=True)
    finally:
        try:
            if record is not None:
                await delete_item(board, 3, view, record["id"], record["revision"])
        finally:
            await close_view(board, 3, view)


async def run(port, pin, pair, full, only=None, peer_id=None, initialize_pin=False, *, quiet=False, manual=False):
    buttons = ble.create_buttons(port, quiet=quiet, manual=manual)
    try:
        await reset_main(buttons)
        if pair:
            # A cleared board has no NimBLE bond. On macOS Core Bluetooth
            # auto-pairs only while the physical pairing window is open.
            await buttons.pair()
            device = await find_board(peer_id)
            try:
                peer_id = device.address
                async with BleakClient(device, timeout=30) as pairing_client:
                    verify_relay_uuids(pairing_client)
                    await Board(pairing_client, buttons).connect_protocols()
            except Exception:
                recent = await asyncio.to_thread(buttons.read_available_log, 8192)
                lines = recent.decode(errors="replace").splitlines()
                relevant = [line for line in lines if any(marker in line for marker in
                            ("Pairing", "ENC change", "security", "bond", "BLE host"))]
                if relevant:
                    print("PAIRING_DIAGNOSTIC\n" + "\n".join(relevant[-20:]), flush=True)
                raise
            await reset_main(buttons)
        run_id = os.urandom(4).hex()
        try:
            async with management_session(buttons, pin, peer_id, initialize_pin=initialize_pin) as (board, peer_id):
                hello = await board.private_plain("device.hello", {})
                verify(isinstance(hello, dict) and isinstance(hello.get(1), str) and hello.get(2, 0) >= 20,
                       "device.hello status")
                info = await board.command("relay", "device.info", {97: board.identity_token, 99: board.management})
                verify(isinstance(info, dict) and all(key in info for key in (1, 5, 8, 18, 19, 20, 22, 23, 24)),
                       "device.info management status")
                print(f"BOARD version={info.get(1)} vaultFormat={info.get(22)}", flush=True)
                capabilities = await item_command(board, "item.capabilities", {97: board.identity_token, 99: board.management})
                verify(capabilities.get(2) <= 768 and isinstance(capabilities.get(5), list) and
                       {row.get(1) for row in capabilities[5]} == {1, 2, 3}, "item.capabilities kinds")
                limits = {row[1]: row for row in capabilities[5]}
                for kind, label in ((1, "Login"), (2, "CreditCard"), (3, "SecureNote")):
                    bucket = {1: "login", 2: "creditCard", 3: "secureNote"}[kind]
                    verify(limits[kind][4] == (NOTE_BODY_MAX_BYTES if kind == 3 else
                           ble.MAIN_ITEM_MESSAGE_BUDGETS[bucket]["recordMaxBytes"]),
                           f"{label} record size capability")
                print(f"PASS device.info and item.capabilities; transfer={capabilities[2]} bytes", flush=True)

                # A view grant is bound to one category; using it for another kind must fail.
                view = await open_view(board, 1)
                try:
                    try:
                        await item_command(board, "item.list", {2: 2, 10: 0, 97: board.identity_token,
                                                                  98: view, 99: board.management})
                    except StatusError as error:
                        verify(error.code == STATUS_CODE["viewRequired"], "view grant is category-bound")
                    else:
                        raise AssertionError("category view grant was accepted for another kind")
                finally:
                    await close_view(board, 1, view)

                if only == "capacity":
                    await fill_notes(board, run_id, NOTE_BODY_MAX_BYTES)
                elif only == "note-count":
                    await fill_notes(board, run_id, 96)
                elif only == "note-performance":
                    await note_performance(board, run_id)
                elif only == "endurance":
                    await endurance_matrix(board, run_id)
                else:
                    for kind, label in ((1, "Login"), (2, "CreditCard"), (3, "SecureNote")):
                        await exercise_kind(board, kind, label, run_id)
                        if full and kind == 3:
                            await exercise_note_boundary(board, run_id)
        except Exception:
            recent = await asyncio.to_thread(buttons.read_available_log, 8192)
            lines = recent.decode(errors="replace").splitlines()
            relevant = [line for line in lines if any(marker in line for marker in
                        ("BLE connected", "BLE disconnected", "ENC change", "timeout", "STEADKEY_TRACE", "item", "Vault", "assert", "abort"))]
            if relevant:
                print("ITEM_DIAGNOSTIC\n" + "\n".join(relevant[-40:]), flush=True)
            raise
        if only is None:
            await reset_main(buttons)
            await exercise_reconnect_and_restart(buttons, pin, run_id, peer_id)
    finally:
        buttons.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", help="explicit fixture serial port")
    parser.add_argument("--pin", default=DEFAULT_PIN.decode(), help="authorized test-board PIN; never printed")
    parser.add_argument("--peer", help="pin discovery to the known board BLE identifier")
    parser.add_argument("--pair", action="store_true", help="only for a separately authorized fixture: open the physical pairing window")
    parser.add_argument("--initialize-pin", action="store_true", help="only for an authorized blank fixture: set the supplied PIN")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--full", "--all", action="store_true", help="bounded CRUD and single-note size boundary only")
    mode.add_argument("--only", choices=("capacity", "note-count", "note-performance", "endurance"),
                      help="explicit stress case, never included in --all")
    parser.add_argument("--disposable-fixture", action="store_true", help="confirm the named fixture is disposable")
    parser.add_argument("--quiet", action="store_true", help="do not wait for UART logs (for quiet/production firmware)")
    parser.add_argument("--manual", action="store_true", help="prompt for manual BOOT/RESET presses without CH340 serial control")
    args = parser.parse_args()
    if not args.peer or bool(args.port) == args.manual:
        parser.error("live item tests require --peer and exactly one of --port or --manual")
    if (args.pair or args.initialize_pin) and not args.disposable_fixture:
        parser.error("--pair and --initialize-pin require --disposable-fixture")
    if args.only and (not args.disposable_fixture or args.pair or args.initialize_pin):
        parser.error("--only requires --peer and --disposable-fixture on an already paired and PIN-configured board")
    if not args.pin.isascii() or not 4 <= len(args.pin) <= 63:
        parser.error("--pin must be an ASCII PIN of length 4..63")
    asyncio.run(asyncio.wait_for(
        run(args.port, args.pin.encode(), args.pair, args.full, args.only, args.peer, args.initialize_pin,
            quiet=args.quiet, manual=args.manual),
        timeout=3600 if args.only else 1800 if args.full else 900))


if __name__ == "__main__":
    main()
