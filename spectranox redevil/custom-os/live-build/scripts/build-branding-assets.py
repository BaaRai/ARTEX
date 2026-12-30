#!/usr/bin/env python3
"""
Compile the 3-part Spectranox Matrix-C Blink 4K Boot Sequence (360 frames, 30fps, 12.0s)
exclusively into:
  1. Initramfs-safe 360-frame 30fps streaming Plymouth theme ('spectranox'):
     - boot-0000.png .. boot-0052.png (Part 1: Matrix rain + portrait)
     - boot-0053.png .. boot-0105.png (Blink Part 2: glowing crimson eye blink -> red circuit transition)
     - boot-0106.png .. boot-0359.png (Blink Part 3: PCB pulses -> blue shield -> SPECTRANOX SECURITY OS -> 100% READY)
  2. Clean hero artwork (gradient-healed boot-0359.png without progress strip) for:
     - Plymouth shutdown / reboot / LUKS password screen (1920x1080)
     - GRUB UEFI splash (1920x1080 with dark readable menu scrim)
     - ISOLINUX BIOS splash (640x480 letterboxed on pure black)
     - 4K XFCE Desktop Wallpaper (3840x2160) & LightDM Login Background (1920x1080)
"""
import concurrent.futures
import os
import shutil
import subprocess
import sys
from PIL import Image, ImageDraw

KIT_DIR = "/build/branding-kit"
PARTS = [
    os.path.join(KIT_DIR, "Spectranox-Matrix-C-Part-1.tar.zst"),
    os.path.join(KIT_DIR, "Spectranox-Blink-Part-2.tar.zst"),
    os.path.join(KIT_DIR, "Spectranox-Blink-Part-3.tar.zst"),
]
OUT_DIR = "/build/branding-compiled"
TMP_EXTRACT = "/lb-work/branding-tmp"

PLYMOUTH_DIR = os.path.join(OUT_DIR, "plymouth", "spectranox")
PLY_FRAMES = os.path.join(PLYMOUTH_DIR, "frames")
BOOT_DIR = os.path.join(OUT_DIR, "boot")
WALL_DIR = os.path.join(OUT_DIR, "wallpapers")
TOTAL_FRAMES = 360

PLYMOUTH_CONF = """[Plymouth Theme]
Name=Spectranox Security OS Blink Sequence
Description=Spectranox Security OS 360-frame 30fps Matrix Blink + Circuit + Shield boot sequence
ModuleName=script

[script]
ImageDir=/usr/share/plymouth/themes/spectranox
ScriptFile=/usr/share/plymouth/themes/spectranox/spectranox.script
"""

# Pure streaming 360-frame Plymouth script (<= 2 frames in RAM, zero OOM).
# Plays boot-0000.png through boot-0359.png once in exact order at 30 fps (12.0s):
#   Matrix binary rain + blinking red eyes -> red circuit pulses -> blue shield &
#   SPECTRANOX SECURITY OS reveal -> glowing progress bar -> holds boot-0359.png
#   cleanly until LightDM / XFCE takes over.
PLYMOUTH_SCRIPT = r'''
// ============================================================================
// Spectranox Security OS — 360-Frame Blink + Circuit + Shield Boot Sequence
// ============================================================================

Window.SetBackgroundTopColor(0.0, 0.0, 0.0);
Window.SetBackgroundBottomColor(0.0, 0.0, 0.0);

screen_w = Window.GetWidth();
screen_h = Window.GetHeight();

// Aspect-preserving 16:9 viewport centered on pure #000000 black
target_w = screen_w;
target_h = Math.Int(screen_w * 9 / 16);
if (target_h > screen_h) {
    target_h = screen_h;
    target_w = Math.Int(screen_h * 16 / 9);
}
offset_x = Math.Int((screen_w - target_w) / 2);
offset_y = Math.Int((screen_h - target_h) / 2);

bg_sprite = Sprite();
bg_sprite.SetX(offset_x);
bg_sprite.SetY(offset_y);
bg_sprite.SetZ(10);

// Clean hero splash (cached once for shutdown, reboot & LUKS password prompt)
splash_raw = Image("splash.png");
splash_scaled = splash_raw.Scale(target_w, target_h);

mode = Plymouth.GetMode();
total_frames = 360;
tick = 0;
last_frame = -1;
sequence_done = 0;
sync_active = 0;

fun pad4(n) {
    if (n < 10) return "000" + n;
    if (n < 100) return "00" + n;
    if (n < 1000) return "0" + n;
    return "" + n;
}

fun show_frame(idx) {
    if (idx < 0) idx = 0;
    if (idx >= total_frames) idx = total_frames - 1;
    if (idx == last_frame) return;
    raw = Image("frames/boot-" + pad4(idx) + ".png");
    if (raw) {
        if (target_w == 1280 && target_h == 720) {
            bg_sprite.SetImage(raw);
        } else {
            bg_sprite.SetImage(raw.Scale(target_w, target_h));
        }
        last_frame = idx;
    }
}

if (mode == "boot" || mode == "resume") {
    show_frame(0);
} else {
    bg_sprite.SetImage(splash_scaled);
    sequence_done = 1;
    shut_text = "Shutting down Spectranox Security OS...";
    if (mode == "reboot") shut_text = "Rebooting Spectranox Security OS...";
    shut_img = Image.Text(shut_text, 0.92, 0.94, 0.98, 1.0, "Sans 13");
    if (shut_img) {
        shut_sprite = Sprite(shut_img);
        shut_sprite.SetX(Math.Int((screen_w - shut_img.GetWidth()) / 2));
        shut_sprite.SetY(offset_y + Math.Int(target_h * 0.86));
        shut_sprite.SetZ(30);
    }
}

// Deterministic Part-3 cinema handoff driven by spectranox-plymouth-wait.sh via:
//   plymouth system-update --progress=0..100
// Guarantees boot-0106..0359 (Red Circuits -> Metallic Ring -> Blue Shield ->
// SPECTRANOX SECURITY OS -> 100% READY) always plays smoothly to completion before LightDM!
fun system_update_callback(pct) {
    if ((mode == "boot" || mode == "resume") && sequence_done == 0) {
        sync_active = 1;
        if (pct < 0) pct = 0;
        if (pct > 100) pct = 100;
        target_idx = 106 + Math.Int(pct * 253 / 100);
        if (target_idx < last_frame) target_idx = last_frame;
        if (pct >= 100 || target_idx >= total_frames - 1) {
            show_frame(total_frames - 1);
            sequence_done = 1;
        } else {
            show_frame(target_idx);
        }
    }
}
Plymouth.SetSystemUpdateFunction(system_update_callback);

// Refresh callback drives Part 1 (Matrix rain) + Part 2 (Crimson eye blink) during initramfs
// and continues forward naturally until system_update_callback takes over for Part 3.
fun refresh_callback() {
    if ((mode == "boot" || mode == "resume") && sequence_done == 0 && sync_active == 0) {
        if (target_w == 1280 && target_h == 720) {
            frame_idx = Math.Int(tick * 30 / 50);
        } else {
            frame_idx = Math.Int(tick * 2);
        }
        if (frame_idx < last_frame) frame_idx = last_frame;
        if (frame_idx >= total_frames - 1) {
            show_frame(total_frames - 1);
            sequence_done = 1;
        } else {
            show_frame(frame_idx);
        }
        tick++;
    }
}
Plymouth.SetRefreshFunction(refresh_callback);

// LUKS Disk Encryption Password Prompt support
pw_prompt_sprite = Sprite();
pw_prompt_sprite.SetZ(50);
pw_bullets_sprite = Sprite();
pw_bullets_sprite.SetZ(51);

fun display_password_callback(prompt, bullets) {
    bg_sprite.SetImage(splash_scaled);
    p_img = Image.Text(prompt, 0.95, 0.96, 0.99, 1.0, "Sans Bold 13");
    if (p_img) {
        pw_prompt_sprite.SetImage(p_img);
        pw_prompt_sprite.SetX(Math.Int((screen_w - p_img.GetWidth()) / 2));
        pw_prompt_sprite.SetY(offset_y + Math.Int(target_h * 0.81));
        pw_prompt_sprite.SetOpacity(1);
    }
    dots = "";
    for (i = 0; i < bullets; i++) dots += "* ";
    if (bullets == 0) dots = "_";
    b_img = Image.Text(dots, 0.92, 0.16, 0.32, 1.0, "Monospace Bold 16");
    if (b_img) {
        pw_bullets_sprite.SetImage(b_img);
        pw_bullets_sprite.SetX(Math.Int((screen_w - b_img.GetWidth()) / 2));
        pw_bullets_sprite.SetY(offset_y + Math.Int(target_h * 0.86));
        pw_bullets_sprite.SetOpacity(1);
    }
}
Plymouth.SetDisplayPasswordFunction(display_password_callback);

fun display_normal_callback() {
    pw_prompt_sprite.SetOpacity(0);
    pw_bullets_sprite.SetOpacity(0);
}
Plymouth.SetDisplayNormalFunction(display_normal_callback);

fun quit_callback() {
    bg_sprite.SetOpacity(0);
}
Plymouth.SetQuitFunction(quit_callback);
'''


def make_clean_hero_4k(src_frame_path: str) -> Image.Image:
    """Create a spotless 4K hero frame from boot-0359.png by healing the bottom progress strip."""
    im = Image.open(src_frame_path).convert("RGB")
    w, h = im.size
    pix = im.load()
    y_top, y_bot = 1760, 1985
    for x in range(w):
        r1, g1, b1 = pix[x, y_top]
        r2, g2, b2 = pix[x, y_bot]
        span = float(y_bot - y_top)
        for y in range(y_top, y_bot + 1):
            t = (y - y_top) / span
            pix[x, y] = (
                int(r1 + (r2 - r1) * t),
                int(g1 + (g2 - g1) * t),
                int(b1 + (b2 - b1) * t),
            )
    return im


def convert_frame(args):
    src, dst = args
    im = Image.open(src).convert("RGB")
    im = im.resize((1280, 720), Image.Resampling.LANCZOS)
    q = im.quantize(colors=256, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.FLOYDSTEINBERG)
    q.save(dst, "PNG", optimize=True)
    return os.path.getsize(dst)


def main():
    for part in PARTS:
        if not os.path.exists(part):
            print(f"ERROR: Missing sequence archive part: {part}", file=sys.stderr)
            sys.exit(1)

    shutil.rmtree(OUT_DIR, ignore_errors=True)
    shutil.rmtree(TMP_EXTRACT, ignore_errors=True)
    for d in (PLY_FRAMES, BOOT_DIR, WALL_DIR, TMP_EXTRACT):
        os.makedirs(d, exist_ok=True)

    print("=== [1/4] Extracting all 3 Spectranox Blink/Matrix-C parts (360 frames) ===")
    for part in PARTS:
        print(f"  Extracting {os.path.basename(part)}...")
        subprocess.run(["tar", "--zstd", "-xf", part, "-C", TMP_EXTRACT], check=True)

    seq_frames_dir = os.path.join(TMP_EXTRACT, "Spectranox-Matrix-C", "frames")
    jobs = []
    for i in range(TOTAL_FRAMES):
        src = os.path.join(seq_frames_dir, f"boot-{i:04d}.png")
        if not os.path.exists(src):
            print(f"ERROR: Missing expected frame {src}", file=sys.stderr)
            sys.exit(1)
        jobs.append((src, os.path.join(PLY_FRAMES, f"boot-{i:04d}.png")))

    print(f"=== [2/4] Compiling all {TOTAL_FRAMES} frames (1280x720 Quant8) ===")
    total_bytes = 0
    workers = max(2, min(12, os.cpu_count() or 4))
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as ex:
        for sz in ex.map(convert_frame, jobs):
            total_bytes += sz
    print(f"  Compiled {TOTAL_FRAMES} frames -> {total_bytes / (1024 * 1024):.2f} MB total")

    print("=== [3/4] Generating spotless 4K wallpaper, LightDM, GRUB & ISOLINUX splashes ===")
    hero_4k = make_clean_hero_4k(os.path.join(seq_frames_dir, f"boot-{TOTAL_FRAMES - 1:04d}.png"))
    raw_hero_backup = "/build/branding-assets/spectranox-hero-original-4k.png"
    os.makedirs(os.path.dirname(raw_hero_backup), exist_ok=True)
    hero_4k.save(raw_hero_backup, "PNG", optimize=True)

    # Build responsive safe-zone 4K desktop wallpaper, LightDM background & custom HD wallpaper pack
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import importlib
    rw = importlib.import_module("build-responsive-wallpapers")
    resp_hero_4k = rw.build_responsive_hero(raw_hero_backup)
    resp_hero_4k.save(os.path.join(WALL_DIR, "spectranox-wallpaper.png"), "PNG", optimize=True)

    resp_hero_1080 = resp_hero_4k.resize((1920, 1080), Image.Resampling.LANCZOS)
    resp_hero_1080.save(os.path.join(WALL_DIR, "spectranox-lightdm.png"), "PNG", optimize=True)

    custom_dir = Path("/build/branding-assets/custom-wallpapers")
    if custom_dir.is_dir():
        for src_file in sorted(custom_dir.iterdir()):
            if src_file.suffix.lower() not in (".jpg", ".jpeg", ".png", ".webp"):
                continue
            dst_path = os.path.join(WALL_DIR, src_file.stem + ".png")
            im = (
                rw.build_responsive_circuit_ring(str(src_file))
                if src_file.stem == "spectranox-circuit-ring"
                else rw.upscale_wallpaper_hd(str(src_file))
            )
            im.save(dst_path, "PNG", optimize=True)

    hero_1080 = hero_4k.resize((1920, 1080), Image.Resampling.LANCZOS)
    hero_1080_q = hero_1080.quantize(colors=256, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.FLOYDSTEINBERG)
    hero_1080_q.save(os.path.join(PLYMOUTH_DIR, "splash.png"), "PNG", optimize=True)

    # Zero-overlap GRUB UEFI (1920x1080) and ISOLINUX BIOS (640x480) splashes + configs
    bm = importlib.import_module("build-boot-menu-assets")
    bm.build_grub_assets(hero_4k)
    bm.build_isolinux_assets(hero_4k)

    print("=== [4/4] Writing Spectranox Plymouth descriptor & streaming script ===")
    with open(os.path.join(PLYMOUTH_DIR, "spectranox.plymouth"), "w", encoding="utf-8", newline="\n") as f:
        f.write(PLYMOUTH_CONF)
    with open(os.path.join(PLYMOUTH_DIR, "spectranox.script"), "w", encoding="utf-8", newline="\n") as f:
        f.write(PLYMOUTH_SCRIPT.lstrip("\n"))

    shutil.rmtree(TMP_EXTRACT, ignore_errors=True)
    ply_size = sum(
        os.path.getsize(os.path.join(r, fn))
        for r, _, fns in os.walk(PLYMOUTH_DIR)
        for fn in fns
    )
    print(f"=== DONE! Total 360-frame Spectranox Blink Plymouth theme size: {ply_size / (1024 * 1024):.2f} MB ===")


if __name__ == "__main__":
    main()
