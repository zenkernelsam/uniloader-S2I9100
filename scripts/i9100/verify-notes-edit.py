#!/usr/bin/env python3
"""Verify Notes input and save on one BUILD-qualified serial owner."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import time

HERE = Path(__file__).resolve().parent


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


ui = module("notes_edit_owner", "ui-session.py")
notes = module("notes_edit_layout", "inspect-notes-layout.py")
b = ui.b


def array_last(read, address, kind):
    if not 4096 <= address <= 0x3fffffe8 or address & 3:
        raise ValueError("Invalid navigation array")
    header = struct.unpack("<6I", read(address, 24))
    count = header[1]
    if not 1 <= count <= 8:
        raise ValueError("Navigation controller count outside bound")
    if kind == "__NSArrayI":
        slot = address + 8 + 4 * (count - 1)
    elif kind == "__NSArrayM":
        capacity, offset, storage = header[2] >> 2, header[3] >> 2, header[5]
        if not count <= capacity <= 64 or offset >= capacity:
            raise ValueError("Invalid mutable navigation array")
        if storage & 3 or not 4096 <= storage <= 0x40000000 - 4 * capacity:
            raise ValueError("Invalid navigation array storage")
        slot = storage + 4 * ((offset + count - 1) % capacity)
    else:
        raise ValueError("Unknown original navigation array class")
    controller = struct.unpack("<I", read(slot, 4))[0]
    if controller & 3 or not 4096 <= controller <= 0x3fffff40:
        raise ValueError("Invalid active Notes controller")
    return controller


def ready(session, kernel, symbols, state, layout, output):
    deadline = time.monotonic() + 20
    for index in range(8):
        target = output / f"ready-{index:02d}"
        target.mkdir()
        current = notes.app.capture(
            session, kernel, symbols, "MobileNotes", layout, target, flags_only=True
        )
        b.o.require(
            (current["pid"], current["task"]) == (state["pid"], state["task"]),
            "Notes identity changed; no input",
        )
        flags = current["flags"]
        if flags["calledNonSuspendedLaunchDelegate"] and not any(
            flags[key]
            for key in (
                "isSuspended", "isSuspendedUnderLock",
                "systemIsAnimatingApplicationLifecycleEvent", "blockInteractionEvents",
            )
        ):
            return current
        b.o.require(time.monotonic() + 1 < deadline, "Notes readiness expired; no input")
        time.sleep(1)
    raise TimeoutError("Notes remains unavailable; no input")


def glyph(raw):
    return b"".join(raw[row * 1920 + 8 * 4:row * 1920 + 40 * 4]
                    for row in range(110, 145))


def exercise(session, kernel, symbols, device, output, record,
             reopen_reference=None, wake_cycle=False):
    layout = json.loads(
        (b.o.ROOT / "research/ios6-alert-dismiss-20261117-0200/ui-runtime-layout.json")
        .read_text()
    )
    before = output / "before-notes"
    before.mkdir()
    reference = notes.capture(session, kernel, symbols, layout, before)
    state = reference["application"]
    navigation = [
        value for value in reference["objects"].values()
        if value["class_name"] == "UINavigationController"
    ]
    b.o.require(len(navigation) == 1, "Ambiguous original Notes navigation")
    navigation = navigation[0]
    offset = navigation["fields"]["_childViewControllers"]["offset"]
    b.o.require(offset == 168, "Original navigation ivar changed")
    navigation_address = int(navigation["address"], 16)
    navigation_isa = next(
        int(address, 16) for address, value in reference["classes"].items()
        if value["name"] == "UINavigationController"
    )
    user = kernel.user_pmap(int(state["pmap"], 16))
    original = module("notes_edit_original", "objc-image.py").MachImage(
        b.o.ROOT / "research/ios6-app-display-code-20261123/MobileNotes",
        reference["uuid"],
    )
    main_slide, cache_slide = int(reference["main_slide"], 16), int(state["slide"], 16)
    with module("notes_edit_strings", "inspect-ui-hierarchy.py").OriginalStrings() as cache:
        def word(address):
            return struct.unpack("<I", user.read(address, 4))[0]

        def class_name(address):
            b.o.require(4096 <= address <= 0x3fffffec and not address & 3,
                        "Invalid runtime class")
            data = word(address + 16) & ~3
            b.o.require(4096 <= data <= 0x3ffffff0, "Invalid runtime class data")
            readonly = word(data + 8) if word(data) & 0x80000000 else data
            name = word(readonly + 16)
            return original.string(name - main_slide, 192) if name < 0x30000000 else cache.string(name - cache_slide)

        def top():
            b.o.require(word(navigation_address) == navigation_isa,
                        "Navigation instance changed; no input")
            array = word(navigation_address + offset)
            controller = array_last(user.read, array, class_name(word(array)))
            return controller, class_name(word(controller))

        def require_top(expected):
            address, name = top()
            b.o.require(name == expected, "Current Notes page is " + name + "; no input")
            record("PAGE_VERIFIED", controller=hex(address), class_name=name)

        def tap(x, y):
            b.o.require(ui.wake_status(kernel, symbols)["blanked"] == 0,
                        "Notes slept before input; no tap")
            value = ui.input_task(
                session, kernel, symbols, dict(action="tap", xy=[x, y], ms=180)
            )
            record("INPUT_COMPLETED", **value)
            time.sleep(.3)

        if ui.wake_status(kernel, symbols)["blanked"]:
            ui.wake_swipe(session, kernel, symbols,
                          dict(xy=[95, 730, 360, 730], ms=600), record)
        else:
            target = output / "awake-application"
            target.mkdir()
            current = notes.app.capture(
                session, kernel, symbols, "MobileNotes", layout, target, flags_only=True
            )
            b.o.require((current["pid"], current["task"]) == (state["pid"], state["task"]),
                        "Notes changed while checking the awake display")
            if current["flags"]["isSuspendedUnderLock"]:
                b.o.require(ui.wake_status(kernel, symbols)["blanked"] == 0,
                            "Lock display slept before swipe; no input")
                record("UNLOCK_AWAKE_DISPLAY", input=ui.input_task(
                    session, kernel, symbols,
                    dict(action="swipe", xy=[95, 730, 360, 730], ms=600)
                ))
        target = output / "before-add-ready"
        target.mkdir()
        state = ready(session, kernel, symbols, state, layout, target)
        require_top("NotesListController")
        if reopen_reference:
            reference_path = b.o.confined(reopen_reference, b.f.REPO / "out")
            metadata = json.loads(reference_path.read_text())
            original_frame = (reference_path.parent / "framebuffer.bin").read_bytes()
            b.o.require(
                metadata["tag"] == symbols.tag and
                (metadata["width"], metadata["height"], metadata["stride"], metadata["format"])
                == (480, 800, 1920, "BGRX32") and
                len(original_frame) == 1536000 and
                hashlib.sha256(original_frame).hexdigest() == metadata["raw_sha256"],
                "Saved Notes row reference is not qualified",
            )
            physical = kernel.u32(symbols["_i9100_fb_physical"])
            b.o.require(0x40000000 <= physical < physical + 1536000 <= 0x80000000,
                        "Notes scanout outside DRAM")
            count = 35 * 1920
            current_row = b"".join(
                kernel.read_phys(physical + 110 * 1920 + offset, min(32768, count - offset))
                for offset in range(0, count, 32768)
            )
            current_glyph = b"".join(current_row[row * 1920 + 8 * 4:row * 1920 + 40 * 4]
                                     for row in range(35))
            b.o.require(current_glyph == glyph(original_frame),
                        "Current saved-note glyph differs; no row tap")
            record("SAVED_ROW_VERIFIED", sha256=hashlib.sha256(current_glyph).hexdigest(),
                   atomic_frame=False)
            require_top("NotesListController")
            tap(100, 124)
            require_top("NotesDisplayController")
        else:
            tap(450, 55)
            keyboard = output / "keyboard"
            keyboard.mkdir()
            geometry = notes.capture_keyboard(kernel, state, keyboard)
            b.o.require(geometry["objects"]["layout"]["layer"]["bounds"] == [0., 0., 360., 216.],
                        "Actual keyboard does not cover the full canvas")
            require_top("NotesDisplayController")
            tap(456, 565)
            require_top("NotesDisplayController")
            tap(440, 55)
            require_top("NotesDisplayController")
            tap(40, 55)
            require_top("NotesListController")
            record("SAVE_NAVIGATION_COMPLETED", pid=state["pid"], task=state["task"])
    target = output / ("reopened-note" if reopen_reference else "saved-list")
    target.mkdir()
    frame = b.frame.capture_frame(kernel, symbols, target, device, 32768, record)
    final = output / "after-save-ready"
    final.mkdir()
    ready(session, kernel, symbols, state, layout, final)
    cycles = {}
    if wake_cycle:
        cycles["home_input"] = ui.input_task(
            session, kernel, symbols, dict(action="home", ms=200)
        )
        target = output / "home"
        target.mkdir()
        cycles["home_frame"] = b.frame.capture_frame(
            kernel, symbols, target, device, 32768, record
        )
        awake = ui.wake_status(kernel, symbols)
        b.o.require(awake["blanked"] == 0, "Display slept before the power test")
        cycles["sleep_input"] = ui.input_task(
            session, kernel, symbols, dict(action="power", ms=200)
        )
        sleeping = ui.wake_status(kernel, symbols)
        b.o.require(sleeping["blanked"] == 1 and
                    sleeping["display_sequence"] > awake["display_sequence"],
                    "Explicit power sleep was not observed")
        record("SLEEP_VERIFIED", **sleeping)
        cycles["wake_swipe"] = ui.wake_swipe(
            session, kernel, symbols, dict(xy=[95, 730, 360, 730], ms=600), record
        )
        target = output / "after-wake"
        target.mkdir()
        cycles["after_wake_frame"] = b.frame.capture_frame(
            kernel, symbols, target, device, 32768, record
        )
        _, ports = session.command("ports MobileNotes")
        (output / "notes-after-home.txt").write_bytes(ports)
        b.o.require(notes.app.identity(ports) == (state["pid"], int(state["task"], 16)),
                    "Notes was replaced during the wake test")
    return dict(
        tag=symbols.tag, pid=state["pid"], task=state["task"],
        frame=frame, cycles=cycles, status=ui.status(session, kernel, symbols),
        limit=("Matched saved-row glyph, reopened its verified controller, and retained "
               "the resulting frame. Inspect the text; disk durability is unverified."
               if reopen_reference else
               "Input and Done/Back completed on verified pages; confirm the saved row "
               "in the frame, then reopen it. Disk durability is unverified."),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--reopen-reference", type=Path)
    parser.add_argument("--wake-cycle", action="store_true")
    args = parser.parse_args()
    if args.wake_cycle and not args.reopen_reference:
        parser.error("--wake-cycle requires --reopen-reference")
    output = b.o.confined(args.output, b.f.REPO / "out")
    b.o.require(not output.exists(), "Fresh verification output required")
    symbols = b.m.Symbols(b.o.confined(args.kernel, b.f.REPO / "out"))
    profile = json.loads(
        (b.o.OUT / "inventory-20261106-211114-download-profile.json").read_text()
    )
    with b.o.host_lock():
        device = b.o.cdc(b.o.Host().inventory())
        b.o.require(device and device["service"].lower() == "usbser"
                    and b.o.normalize_location(device["location"]) == profile["location"],
                    "Approved OS6 device missing")
        output.mkdir()
        transport = None
        with (output / "events.jsonl").open("x", encoding="utf8") as events, (
            output / "received.bin"
        ).open("xb") as captured:
            def record(phase, **fields):
                row = dict(time=datetime.now(timezone.utc).isoformat(), phase=phase, **fields)
                events.write(json.dumps(row) + "\n")
                events.flush()
                if phase in ("OPEN_OK", "DTR_OK", "PAGE_VERIFIED",
                             "SAVE_NAVIGATION_COMPLETED", "DONE", "STOP", "CLOSED"):
                    print(json.dumps(row), flush=True)
            try:
                transport = b.f.WinTransport(device["port"], record)
                session = ui.OwnerSession(transport, symbols.tag, record, captured,
                                          timeout=20, seconds=300, allow_input_test=True)
                session.handshake()
                kernel = b.m.Kernel(session, symbols)
                (output / "before.json").write_text(
                    json.dumps(ui.status(session, kernel, symbols), indent=2) + "\n"
                )
                result = exercise(session, kernel, symbols, device, output, record,
                                  args.reopen_reference, args.wake_cycle)
                (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
                record("DONE", power=result["status"]["power"])
            except BaseException as error:
                record("STOP", error=str(error), retry=False)
                raise
            finally:
                if transport:
                    transport.close()
                record("CLOSED")


if __name__ == "__main__":
    main()
