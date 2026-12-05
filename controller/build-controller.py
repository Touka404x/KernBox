#!/usr/bin/env python3
"""Builds the minimalist pure-Java KernBox Controller APK (dist/KernBox.apk)."""

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

SOURCE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SOURCE.parent
IS_WIN = os.name == "nt"
FIXED_DATE = (2026, 11, 25, 0, 0, 0)


def read_default_version() -> str:
    """Read the canonical release version from root VERSION (fallback '1.4.0')."""
    ver_file = REPO_ROOT / "VERSION"
    if ver_file.is_file():
        val = ver_file.read_text(encoding="utf-8").strip().lstrip("vV")
        if val:
            return val
    return "1.4.0"


def version_to_code(ver: str) -> str:
    """Convert semver 'major.minor.patch' to a monotonic integer code (e.g. 1.4.0 -> '10400')."""
    parts = [int(p) for p in ver.strip().lstrip("vV").split(".") if p.isdigit()]
    if len(parts) >= 3:
        return str(parts[0] * 10000 + parts[1] * 100 + parts[2])
    if len(parts) == 2:
        return str(parts[0] * 10000 + parts[1] * 100)
    if len(parts) == 1:
        return str(parts[0] * 10000)
    return "10000"


def fixed_zipinfo(arcname: str) -> ZipInfo:
    zi = ZipInfo(filename=arcname, date_time=FIXED_DATE)
    zi.compress_type = ZIP_DEFLATED
    return zi


def exe_name(base: str, win_ext: str = ".exe") -> str:
    return f"{base}{win_ext}" if IS_WIN else base


def resolve_toolchain(args: argparse.Namespace) -> dict:
    jdk_str = args.jdk or os.environ.get("JAVA_HOME") or ""
    if not jdk_str:
        javac_on_path = shutil.which("javac")
        if javac_on_path:
            jdk_str = str(pathlib.Path(javac_on_path).resolve().parent.parent)
    if not jdk_str:
        raise RuntimeError("Missing JDK: pass --jdk or set JAVA_HOME")
    jdk = pathlib.Path(jdk_str)
    jdk_bin = jdk / "bin"

    sdk_str = args.sdk or os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME") or ""
    if not sdk_str:
        raise RuntimeError("Missing Android SDK: pass --sdk or set ANDROID_SDK_ROOT / ANDROID_HOME")
    sdk = pathlib.Path(sdk_str)

    platform = sdk / "platforms" / "android-35" / "android.jar"
    if not platform.is_file():
        hits = sorted((sdk / "platforms").glob("android-*/android.jar"), reverse=True)
        if not hits:
            raise FileNotFoundError(f"No android.jar found under {sdk / 'platforms'}")
        platform = hits[0]

    tools_dir = sdk / "build-tools" / "35.0.0"
    if not tools_dir.is_dir():
        bt_dirs = sorted((sdk / "build-tools").iterdir(), reverse=True)
        if not bt_dirs:
            raise FileNotFoundError(f"No build-tools found under {sdk / 'build-tools'}")
        tools_dir = bt_dirs[0]

    env = dict(os.environ)
    env["JAVA_HOME"] = str(jdk)
    env["PATH"] = str(jdk_bin) + os.pathsep + env.get("PATH", "")

    return {
        "java": jdk_bin / exe_name("java"),
        "javac": jdk_bin / exe_name("javac"),
        "keytool": jdk_bin / exe_name("keytool"),
        "platform": platform,
        "d8": tools_dir / exe_name("d8", ".bat"),
        "d8_jar": tools_dir / "lib" / "d8.jar",
        "aapt": tools_dir / exe_name("aapt"),
        "aapt2": tools_dir / exe_name("aapt2"),
        "zipalign": tools_dir / exe_name("zipalign"),
        "apksigner": tools_dir / exe_name("apksigner", ".bat"),
        "apksigner_jar": tools_dir / "lib" / "apksigner.jar",
        "env": env,
    }


def run_cmd(tc: dict, *arguments):
    str_args = [str(v) for v in arguments]
    if IS_WIN and str_args[0].lower().endswith(".bat"):
        str_args = ["cmd", "/c", *str_args]
    subprocess.run(str_args, env=tc["env"], check=True)


def stage_resources(res_dir: pathlib.Path) -> None:
    static_res = SOURCE / "res"
    if static_res.is_dir():
        shutil.copytree(static_res, res_dir, dirs_exist_ok=True)

    icons_root = REPO_ROOT / "assets" / "android"
    drawable_dir = res_dir / "drawable-nodpi"
    drawable_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(icons_root / "ic_launcher_adaptive_432.png", drawable_dir / "ic_launcher_foreground.png")

    for density in ("mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi"):
        src_png = icons_root / f"mipmap-{density}" / "ic_launcher.png"
        dst_dir = res_dir / f"mipmap-{density}"
        dst_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_png, dst_dir / "ic_launcher.png")
        shutil.copyfile(src_png, dst_dir / "ic_launcher_round.png")

    anydpi_dir = res_dir / "mipmap-anydpi-v26"
    anydpi_dir.mkdir(parents=True, exist_ok=True)
    adaptive_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n'
        '    <background android:drawable="@color/ic_launcher_background" />\n'
        '    <foreground android:drawable="@drawable/ic_launcher_foreground" />\n'
        "</adaptive-icon>\n"
    )
    (anydpi_dir / "ic_launcher.xml").write_text(adaptive_xml, encoding="utf-8", newline="\n")
    (anydpi_dir / "ic_launcher_round.xml").write_text(adaptive_xml, encoding="utf-8", newline="\n")

    values_dir = res_dir / "values"
    values_dir.mkdir(parents=True, exist_ok=True)
    (values_dir / "icon_colors.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<resources>\n"
        '    <color name="ic_launcher_background">#F2EEE2</color>\n'
        "</resources>\n",
        encoding="utf-8",
        newline="\n",
    )


def build_apk(args: argparse.Namespace) -> pathlib.Path:
    tc = resolve_toolchain(args)
    output = pathlib.Path(args.out) if args.out else (REPO_ROOT / "dist" / "KernBox.apk")
    output.parent.mkdir(parents=True, exist_ok=True)

    java_sources = sorted((SOURCE / "java").rglob("*.java"))
    if not java_sources:
        raise RuntimeError(f"No .java sources found under {SOURCE / 'java'}")

    with TemporaryDirectory(prefix="kernbox-controller-") as tmp:
        staging = pathlib.Path(tmp)
        key = pathlib.Path(args.keystore) if args.keystore else (staging / "ephemeral-debug.p12")
        alias = args.alias
        storepass = args.storepass
        if not args.keystore:
            run_cmd(
                tc,
                tc["keytool"],
                "-genkeypair",
                "-alias",
                alias,
                "-keystore",
                key,
                "-storetype",
                "PKCS12",
                "-storepass",
                storepass,
                "-dname",
                "CN=KernBox Controller",
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-validity",
                "365",
            )

        res_dir = staging / "res"
        stage_resources(res_dir)
        compiled_res = staging / "compiled-res.zip"
        run_cmd(tc, tc["aapt2"], "compile", "--dir", res_dir, "-o", compiled_res)

        gen_java = staging / "gen"
        gen_java.mkdir()
        unsigned = staging / "unsigned.apk"
        ver_name = (getattr(args, "version", "") or read_default_version()).strip().lstrip("vV")
        ver_code = version_to_code(ver_name)
        run_cmd(
            tc,
            tc["aapt2"],
            "link",
            "-o",
            unsigned,
            "-I",
            tc["platform"],
            "--manifest",
            SOURCE / "AndroidManifest.xml",
            "--java",
            gen_java,
            "--min-sdk-version",
            "26",
            "--target-sdk-version",
            "35",
            "--version-name",
            ver_name,
            "--version-code",
            ver_code,
            "--auto-add-overlay",
            compiled_res,
        )

        generated_r = sorted(gen_java.rglob("*.java"))
        classes = staging / "classes"
        classes.mkdir()
        run_cmd(
            tc,
            tc["javac"],
            "--release",
            "8",
            "-encoding",
            "UTF-8",
            "-Xlint:all,-options",
            "-Werror",
            "-classpath",
            tc["platform"],
            "-d",
            classes,
            *java_sources,
            *generated_r,
        )

        jar = staging / "classes.jar"
        with ZipFile(jar, "w") as archive:
            for compiled in sorted(classes.rglob("*.class"), key=lambda p: p.relative_to(classes).as_posix()):
                archive.writestr(fixed_zipinfo(compiled.relative_to(classes).as_posix()), compiled.read_bytes())

        if IS_WIN and tc["d8_jar"].is_file():
            run_cmd(tc, tc["java"], "-cp", tc["d8_jar"], "com.android.tools.r8.D8", "--min-api", "26", "--release", "--lib", tc["platform"], "--output", staging, jar)
        else:
            run_cmd(tc, tc["d8"], "--min-api", "26", "--release", "--lib", tc["platform"], "--output", staging, jar)
        with ZipFile(unsigned, "a") as archive:
            archive.writestr(fixed_zipinfo("classes.dex"), (staging / "classes.dex").read_bytes())

        aligned = staging / "aligned.apk"
        run_cmd(tc, tc["zipalign"], "-f", "4", unsigned, aligned)
        ks_pass_arg = f"env:{args.storepass_env}" if args.storepass_env else f"pass:{storepass}"
        signer_prefix = [tc["java"], "-jar", tc["apksigner_jar"]] if (IS_WIN and tc["apksigner_jar"].is_file()) else [tc["apksigner"]]
        run_cmd(
            tc,
            *signer_prefix,
            "sign",
            "--ks",
            key,
            "--ks-key-alias",
            alias,
            "--ks-pass",
            ks_pass_arg,
            "--out",
            output,
            aligned,
        )

    verify_cmd = (
        [str(tc["java"]), "-jar", str(tc["apksigner_jar"])]
        if (IS_WIN and tc["apksigner_jar"].is_file())
        else [str(tc["apksigner"])]
    )
    verify_cmd.extend(["verify", "--print-certs", str(output)])
    verify_res = subprocess.run(verify_cmd, env=tc["env"], check=True, capture_output=True, text=True)
    sys.stdout.write(verify_res.stdout)
    for line in verify_res.stdout.splitlines():
        if "SHA-256 digest:" in line:
            digest = line.split("SHA-256 digest:", 1)[1].strip().lower()
            print(f"CERT_SHA256={digest}")
            break
    run_cmd(tc, tc["aapt"], "dump", "badging", output)
    print(f"BUILT_APK={output} SIZE={output.stat().st_size}")
    return output


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Build KernBox.apk companion controller")
    p.add_argument("--out", help="Output APK path (default: dist/KernBox.apk)")
    p.add_argument("--version", default=read_default_version(), help="Release version string (default: root VERSION)")
    p.add_argument("--keystore", help="Optional PKCS12/JKS release keystore path")
    p.add_argument("--alias", default="kernbox-controller", help="Keystore key alias")
    p.add_argument("--storepass", default="android", help="Keystore password")
    p.add_argument("--storepass-env", default="", help="Env var name holding keystore password (passed via env:VAR)")
    p.add_argument("--jdk", help="JDK home path (overrides JAVA_HOME)")
    p.add_argument("--sdk", help="Android SDK path (overrides ANDROID_SDK_ROOT)")
    args = p.parse_args(argv)
    build_apk(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
