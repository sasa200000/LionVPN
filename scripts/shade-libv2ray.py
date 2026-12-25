#!/usr/bin/env python3
"""Shade + verify the patterniha libv2ray Xray AAR for LionVPN.

Same proven recipe as the Mozilla core shade in ci-build.yml:
  go/**           -> xr/**            (gomobile support classes)
  libgojni.so     -> libxrgjni.so     (native library)
  JNI symbols      Java_go_Seq_* etc. -> Java_xr_Seq_* (same-length swaps)
ELF hash tables (.gnu.hash converted to SysV DT_HASH over the same region,
pre-existing DT_HASH rebuilt) so every renamed symbol still resolves via
dlsym — the GNU hash bucket order would otherwise orphan renamed symbols.

Input : libv2ray.aar  (patterniha/AndroidLibXrayLite, SHA-256 pinned)
Output: libv2ray-shaded.aar
"""
import hashlib
import os
import struct
import sys
import zipfile

SRC = sys.argv[1] if len(sys.argv) > 1 else "libv2ray.aar"
DST = sys.argv[2] if len(sys.argv) > 2 else "libv2ray-shaded.aar"
EXPECT_SHA256 = os.environ.get("SHADE_EXPECT_SHA256", os.environ.get("LIBV2RAY_SHA256", "")).strip().lower()
OLD_PKG = b"go/"
# Shade target is selectable so this one script serves every gomobile AAR:
#   xr  -> libv2ray (Xray),  pg -> psiphon-tunnel-core (Psiphon)
SHADE_SUFFIX = os.environ.get("SHADE_SUFFIX", "xr").strip().lower()
if SHADE_SUFFIX not in ("xr", "pg"):
    raise SystemExit("SHADE_SUFFIX must be xr or pg")
NEW_PKG = (SHADE_SUFFIX + "/").encode()
OLD_LIB = b"gojni"
NEW_LIB = (SHADE_SUFFIX + "gni").encode()  # xrgni / pggni, same length as gojni (5)
NEW_JNI_PREFIX = ("Java_" + SHADE_SUFFIX + "_Seq_init").encode()
assert len(OLD_LIB) == len(NEW_LIB)


def elf_gnu_hash(name: bytes) -> int:
    h = 5381
    for c in name:
        h = ((h * 33) + c) & 0xFFFFFFFF
    return h


def elf_sysv_hash(name: bytes) -> int:
    h = 0
    for c in name:
        h = (h << 4) + c
        g = h & 0xF0000000
        if g:
            h ^= g >> 24
        h &= ~g
        h &= 0xFFFFFFFF
    return h


def elf_parse(data):
    assert data[:4] == b"\x7fELF" and data[5] == 1, "not a little-endian ELF"
    is64 = data[4] == 2
    if is64:
        e_phoff, = struct.unpack_from("<Q", data, 32)
        e_shoff, = struct.unpack_from("<Q", data, 40)
        e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHHH", data, 52)
    else:
        e_phoff, = struct.unpack_from("<I", data, 28)
        e_shoff, = struct.unpack_from("<I", data, 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 42)
    loads, dyn, sections = [], None, (e_shoff, e_shentsize, e_shnum, e_shstrndx)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if is64:
            p_type, p_flags, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from("<IIQQQQQQ", data, off)
        else:
            p_type, p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<IIIII", data, off)
        if p_type == 1:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == 2:
            dyn = (p_offset, p_filesz)
    assert dyn, "no PT_DYNAMIC"

    def v2o(v):
        for va, fo, fs in loads:
            if va <= v < va + fs:
                return fo + (v - va)
        raise ValueError("vaddr not in PT_LOAD: %x" % v)

    tags = {}
    o, end = dyn[0], dyn[0] + dyn[1]
    while o < end:
        if is64:
            tag, val = struct.unpack_from("<QQ", data, o)
            o += 16
        else:
            tag, val = struct.unpack_from("<II", data, o)
            o += 8
        if tag == 0:
            break
        tags[tag] = val
    nsyms = 0
    e_shoff, e_shentsize, e_shnum, e_shstrndx = sections
    if e_shoff and e_shnum and e_shstrndx:
        for i in range(e_shnum):
            soff = e_shoff + i * e_shentsize
            if is64:
                _, sh_type, _, _, sh_offset, sh_size, _, _, _, sh_entsize = struct.unpack_from("<IIQQQQIIQQ", data, soff)
            else:
                _, sh_type, _, _, sh_offset, sh_size, _, _, _, sh_entsize = struct.unpack_from("<IIIIIIIIII", data, soff)
            if sh_type == 11 and sh_entsize:
                nsyms = sh_size // sh_entsize
    if not nsyms:
        if 4 in tags:
            nsyms = struct.unpack_from("<I", data, v2o(tags[4]) + 4)[0]
    assert nsyms, "cannot determine dynsym count"
    return is64, v2o, tags, nsyms


def elf_names(data, is64, v2o, tags, nsyms):
    strtab = v2o(tags[5])
    symtab = v2o(tags[6])
    syment = tags.get(11, 24 if is64 else 16)
    out = []
    for i in range(nsyms):
        st_name, = struct.unpack_from("<I", data, symtab + i * syment)
        e = data.index(0, strtab + st_name)
        out.append(bytes(data[strtab + st_name:e]))
    return out


def elf_convert_hash_tables(path):
    data = bytearray(open(path, "rb").read())
    is64, v2o, tags, nsyms = elf_parse(data)
    names = elf_names(data, is64, v2o, tags, nsyms)
    if 0x6FFFFEF5 in tags:
        g = v2o(tags[0x6FFFFEF5])
        nbuckets, symoffset, bloom_size, bloom_shift = struct.unpack_from("<IIII", data, g)
        word = 8 if is64 else 4
        gnu_size = 16 + bloom_size * word + nbuckets * 4 + (nsyms - symoffset) * 4
        nbucket = (gnu_size - 8) // 4 - nsyms
        if nbucket < 1:
            return ["%s: .gnu.hash region too small for SysV table (%d bytes, %d syms)" % (path, gnu_size, nsyms)]
        buckets = [0] * nbucket
        chains = [0] * nsyms
        for i in range(1, nsyms):
            h = elf_sysv_hash(names[i])
            b = h % nbucket
            chains[i] = buckets[b]
            buckets[b] = i
        struct.pack_into("<II", data, g, nbucket, nsyms)
        for i, v in enumerate(buckets):
            struct.pack_into("<I", data, g + 8 + i * 4, v)
        for i, v in enumerate(chains):
            struct.pack_into("<I", data, g + 8 + nbucket * 4 + i * 4, v)
        if is64:
            e_phoff, = struct.unpack_from("<Q", data, 32)
            e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
        else:
            e_phoff, = struct.unpack_from("<I", data, 28)
            e_phentsize, e_phnum = struct.unpack_from("<HH", data, 42)
        flipped = False
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if is64:
                p_type, _, p_offset, _, _, p_filesz, _, _ = struct.unpack_from("<IIQQQQQQ", data, off)
            else:
                p_type, p_offset, _, _, p_filesz = struct.unpack_from("<IIIII", data, off)
            if p_type != 2:
                continue
            o, end = p_offset, p_offset + p_filesz
            while o < end:
                tag, val = struct.unpack_from("<QQ" if is64 else "<II", data, o)
                if tag == 0:
                    break
                if tag == 0x6FFFFEF5:
                    struct.pack_into("<Q" if is64 else "<I", data, o, 4)
                    flipped = True
                    break
                o += 16 if is64 else 8
        if not flipped:
            return ["%s: DT_GNU_HASH dynamic entry not found to flip" % path]
    if 4 in tags:
        if tags[4] != tags.get(0x6FFFFEF5, tags[4]):
            ho = v2o(tags[4])
            nbucket, nchain = struct.unpack_from("<II", data, ho)
            buckets = [0] * nbucket
            chains = [0] * nchain
            for i in range(1, nsyms):
                h = elf_sysv_hash(names[i])
                b = h % nbucket
                chains[i] = buckets[b]
                buckets[b] = i
            for i, v in enumerate(buckets):
                struct.pack_into("<I", data, ho + 8 + i * 4, v)
            for i, v in enumerate(chains):
                struct.pack_into("<I", data, ho + 8 + nbucket * 4 + i * 4, v)
    open(path, "wb").write(data)
    return []


def elf_dlsym(path, target):
    data = open(path, "rb").read()
    is64, v2o, tags, nsyms = elf_parse(bytearray(data))
    names = elf_names(bytearray(data), is64, v2o, tags, nsyms)
    if 0x6FFFFEF5 in tags:
        g = v2o(tags[0x6FFFFEF5])
        nbuckets, symoffset, bloom_size, bloom_shift = struct.unpack_from("<IIII", data, g)
        word = 8 if is64 else 4
        bloom_off = g + 16
        buckets_off = bloom_off + bloom_size * word
        chains_off = buckets_off + nbuckets * 4
        h = elf_gnu_hash(target)
        wb = (h // (word * 8)) % bloom_size
        w, = struct.unpack_from("<Q" if is64 else "<I", data, bloom_off + wb * word)
        mask = (1 << (h % (word * 8))) | (1 << ((h >> bloom_shift) % (word * 8)))
        if w & mask == mask:
            i, = struct.unpack_from("<I", data, buckets_off + (h % nbuckets) * 4)
            while i != 0 and i >= symoffset:
                hc, = struct.unpack_from("<I", data, chains_off + (i - symoffset) * 4)
                if (hc | 1) == (h | 1) and names[i] == target:
                    return True
                if hc & 1:
                    break
                i += 1
    if 4 in tags:
        ho = v2o(tags[4])
        nbucket, nchain = struct.unpack_from("<II", data, ho)
        b_off = ho + 8
        c_off = b_off + nbucket * 4
        i, = struct.unpack_from("<I", data, b_off + (elf_sysv_hash(target) % nbucket) * 4)
        while i != 0:
            if names[i] == target:
                return True
            i, = struct.unpack_from("<I", data, c_off + i * 4)
        return False
    return False


def elf_verify(path):
    problems = []
    data = open(path, "rb").read()
    is64, v2o, tags, nsyms = elf_parse(bytearray(data))
    symtab = v2o(tags[6])
    syment = tags.get(11, 24 if is64 else 16)
    names = elf_names(bytearray(data), is64, v2o, tags, nsyms)
    miss = []
    for i in range(nsyms):
        shndx, = struct.unpack_from("<H", data, symtab + i * syment + (6 if is64 else 14))
        if shndx == 0 or not names[i]:
            continue
        if not elf_dlsym(path, names[i]):
            miss.append(names[i].decode("latin1"))
    if miss:
        problems.append("%s: dlsym miss after hash rebuild: %s" % (path, miss[:8]))
    if elf_dlsym(path, b"Java_go_Seq_init"):
        problems.append("%s: old Java_go_Seq_init still resolvable" % path)
    if NEW_JNI_PREFIX in names and not elf_dlsym(path, NEW_JNI_PREFIX):
        problems.append("%s: %s NOT resolvable after hash conversion" % (path, NEW_JNI_PREFIX.decode()))
    return problems


def main():
    problems = []
    raw = open(SRC, "rb").read()
    digest = hashlib.sha256(raw).hexdigest()
    if EXPECT_SHA256 and digest != EXPECT_SHA256:
        problems.append("libv2ray.aar sha256 mismatch: got %s want %s" % (digest, EXPECT_SHA256))
    print("libv2ray.aar sha256:", digest)
    tmp = "_shaded_" + SHADE_SUFFIX
    import shutil
    if os.path.isdir(tmp):
        shutil.rmtree(tmp)
    with zipfile.ZipFile(SRC) as z:
        z.extractall(tmp)
    # The AAR manifest declares minSdk 29 (gomobile default); LionVPN ships
    # minSdk 24 and the Xray core itself only needs API 24+ basics. Lower it
    # in the shaded copy or the manifest merger refuses the whole app.
    manifest_path = os.path.join(tmp, "AndroidManifest.xml")
    if os.path.isfile(manifest_path):
        with open(manifest_path, "r", encoding="utf-8", errors="replace") as f:
            mtxt = f.read()
        import re as _re
        def _lower(m):
            v = int(m.group(1))
            return 'android:minSdkVersion="24"' if v > 24 else m.group(0)
        lowered, n = _re.subn(r'android:minSdkVersion="(\d+)"', _lower, mtxt)
        if n:
            if lowered != mtxt:
                with open(manifest_path, "w", encoding="utf-8") as f:
                    f.write(lowered)
                print("lowered AAR minSdkVersion to 24")
    # consumer rules
    for rules_name in ("proguard.txt", "consumer-rules.pro"):
        rules = os.path.join(tmp, rules_name)
        if os.path.isfile(rules):
            with open(rules, "rb") as f:
                data = f.read()
            with open(rules, "wb") as f:
                f.write(data.replace(b" go.**", b" " + NEW_PKG[:-1] + b".**"))
    renamed_abis = []
    for base in ("jni", "lib"):
        d = os.path.join(tmp, base)
        if not os.path.isdir(d):
            continue
        for abi in sorted(os.listdir(d)):
            src = os.path.join(d, abi, "libgojni.so")
            if os.path.exists(src):
                os.rename(src, os.path.join(d, abi, "lib" + NEW_LIB.decode() + ".so"))
                renamed_abis.append(base + "/" + abi)
    cj = os.path.join(tmp, "classes.jar")
    with zipfile.ZipFile(cj) as z:
        entries = [(n, z.read(n)) for n in z.namelist()]
    out_entries = []
    gojni_classes = []
    renamed_classes = []
    for name, data in entries:
        if name.startswith("go/"):
            name = NEW_PKG.decode() + name[3:]
            renamed_classes.append(name)
        if name.endswith(".class"):
            if OLD_LIB in data:
                gojni_classes.append(name)
                data = data.replace(OLD_LIB, NEW_LIB)
            data = data.replace(OLD_PKG, NEW_PKG)
            if b"go/" in data:
                problems.append("class %s still references go/ after shade" % name)
        elif name == "proguard.txt":
            data = data.replace(b" go.**", b" " + NEW_PKG[:-1] + b".**")
        out_entries.append((name, data))
    seq_cls = [(n, d) for n, d in out_entries if n == NEW_PKG.decode() + "Seq.class"]
    if not seq_cls:
        problems.append("%sSeq.class missing after shade" % NEW_PKG.decode())
    elif NEW_LIB not in seq_cls[0][1]:
        problems.append("%sSeq.class does not call loadLibrary(%s)" % (NEW_PKG.decode(), NEW_LIB.decode()))
    with zipfile.ZipFile(cj, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in out_entries:
            z.writestr(name, data)
    so_patched = 0
    for base in ("jni", "lib"):
        d = os.path.join(tmp, base)
        if not os.path.isdir(d):
            continue
        for abi in sorted(os.listdir(d)):
            so = os.path.join(d, abi, "lib" + NEW_LIB.decode() + ".so")
            if not os.path.exists(so):
                continue
            with open(so, "rb") as f:
                data = bytearray(f.read())
            # same-length swaps: gojni -> xrgni/pggni, Java_go_ -> Java_xr_/Java_pg_
            data = data.replace(b"Java_go_", ("Java_" + SHADE_SUFFIX + "_").encode())
            data = data.replace(OLD_LIB, NEW_LIB)
            # gomobile also embeds the package path strings "go/Seq" etc. — patch them too
            data = data.replace(b"go/Seq", NEW_PKG + b"Seq")
            data = data.replace(b"go/Universe", NEW_PKG + b"Universe")
            open(so, "wb").write(data)
            so_patched += 1
            problems.extend(elf_convert_hash_tables(so))
            problems.extend(elf_verify(so))
    print("shaded: abis=%s so_patched=%d gojni_classes=%s renamed_go_classes=%d" %
          (renamed_abis, so_patched, gojni_classes, len(renamed_classes)))
    if len(renamed_abis) < 3:
        problems.append("native libs renamed in <3 abis: %s" % renamed_abis)
    if problems:
        for p in problems:
            print("ERROR:", p)
        return 1
    with zipfile.ZipFile(DST, "w", zipfile.ZIP_DEFLATED) as z:
        for root, dirs, files in os.walk(tmp):
            for fn in files:
                full = os.path.join(root, fn)
                arc = os.path.relpath(full, tmp)
                z.write(full, arc)
    print("wrote", DST)
    return 0


if __name__ == "__main__":
    sys.exit(main())
