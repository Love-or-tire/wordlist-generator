#!/usr/bin/env python3
"""
Advanced Wordlist & Password Generator (Python 3 standard library only).

Supports:
- Sequential brute-force streaming with instant O(L) --resume and prefix pruning
- Cryptographically secure random generation (--mode random, optional --unique)
- Mask/pattern generation (--mode pattern, e.g. 'Admin?d?d?d?d?s')
- Flexible character sets, strict multi-class enforcement, repeat filtering
- Exact combinatorics, entropy, and storage estimation (--stats)
- Direct stdout piping or automatic .gz compression when saving to file
"""

import argparse
import gzip
import itertools
import math
import secrets
import string
import sys
import time
from typing import Iterator, Optional, TextIO

UPPER = string.ascii_uppercase       # 26: A-Z
LOWER = string.ascii_lowercase       # 26: a-z
DIGITS = string.digits               # 10: 0-9
SPECIAL = string.punctuation         # 32: !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~
AMBIGUOUS = set("0Oo1lI|")


def build_charsets(
    use_upper: bool,
    use_lower: bool,
    use_digits: bool,
    use_special: bool,
    custom_special: Optional[str],
    exclude_chars: str,
    exclude_ambiguous: bool,
) -> tuple[list[str], str]:
    """Return active character groups and the combined deduplicated charset."""
    excluded = set(exclude_chars)
    if exclude_ambiguous:
        excluded |= AMBIGUOUS

    def clean(s: str) -> str:
        seen: set[str] = set()
        out: list[str] = []
        for ch in s:
            if ch not in excluded and ch not in seen and not ch.isspace():
                seen.add(ch)
                out.append(ch)
        return "".join(out)

    groups: list[str] = []
    if use_upper:
        g = clean(UPPER)
        if g:
            groups.append(g)
    if use_lower:
        g = clean(LOWER)
        if g:
            groups.append(g)
    if use_digits:
        g = clean(DIGITS)
        if g:
            groups.append(g)
    if use_special:
        g = clean(custom_special if custom_special is not None else SPECIAL)
        if g:
            groups.append(g)

    combined = clean("".join(groups))
    return groups, combined


def build_char_masks(groups: list[str]) -> tuple[dict[str, int], int]:
    """Build bitmask lookup table for fast strict-mode validation."""
    masks: dict[str, int] = {}
    for idx, grp in enumerate(groups):
        bit = 1 << idx
        for ch in grp:
            masks[ch] = masks.get(ch, 0) | bit
    full_mask = (1 << len(groups)) - 1
    return masks, full_mask


def passes_filters(
    chars: tuple[str, ...] | str,
    strict: bool,
    char_masks: dict[str, int],
    full_mask: int,
    max_repeat: Optional[int],
) -> bool:
    """Validate strict class coverage and max consecutive identical characters."""
    if max_repeat is not None:
        run = 1
        prev = ""
        for ch in chars:
            if ch == prev:
                run += 1
                if run > max_repeat:
                    return False
            else:
                prev = ch
                run = 1

    if strict:
        mask = 0
        for ch in chars:
            mask |= char_masks.get(ch, 0)
            if mask == full_mask:
                return True
        return False

    return True


def _increment_at(indices: list[int], pos: int, base: int) -> bool:
    """Zero out indices after pos and increment at pos with carry. Return False on overflow."""
    for j in range(pos + 1, len(indices)):
        indices[j] = 0
    while pos >= 0:
        indices[pos] += 1
        if indices[pos] < base:
            return True
        indices[pos] = 0
        pos -= 1
    return False


def _iter_pruned(
    charset: str,
    length: int,
    strict: bool,
    idx_masks: list[int],
    full_mask: int,
    max_repeat: Optional[int],
    start_indices: Optional[list[int]] = None,
) -> Iterator[str]:
    """
    Yield valid strings of given length in lexicographic order.
    Prunes invalid prefixes in O(L) so --max-repeat and --strict never stall.
    """
    base = len(charset)
    indices = list(start_indices) if start_indices is not None else [0] * length

    while True:
        bad_pos = -1
        mask = 0
        run = 0
        prev_idx = -1

        for pos in range(length):
            cur = indices[pos]
            if max_repeat is not None:
                if cur == prev_idx:
                    run += 1
                    if run > max_repeat:
                        bad_pos = pos
                        break
                else:
                    prev_idx = cur
                    run = 1

            if strict:
                mask |= idx_masks[cur]
                if mask != full_mask:
                    missing = (full_mask & ~mask).bit_count()
                    if missing > (length - 1 - pos):
                        bad_pos = pos
                        break

        if bad_pos != -1:
            if not _increment_at(indices, bad_pos, base):
                return
            continue

        yield "".join(charset[i] for i in indices)
        if not _increment_at(indices, length - 1, base):
            return


def generate_sequential(
    min_len: int,
    max_len: int,
    charset: str,
    strict: bool,
    char_masks: dict[str, int],
    full_mask: int,
    max_repeat: Optional[int],
    prefix: str,
    suffix: str,
    resume: Optional[str],
    limit: Optional[int],
) -> Iterator[str]:
    """Yield passwords sequentially from min_len to max_len with optional resume."""
    start_len = min_len
    start_indices: Optional[list[int]] = None
    idx_masks = [char_masks.get(ch, 0) for ch in charset]

    if resume is not None:
        char_to_idx = {ch: i for i, ch in enumerate(charset)}
        indices = [char_to_idx[ch] for ch in resume]
        if _increment_at(indices, len(indices) - 1, len(charset)):
            start_len = len(resume)
            start_indices = indices
        else:
            start_len = len(resume) + 1
            start_indices = None

    count = 0
    for length in range(start_len, max_len + 1):
        if start_indices is not None and length == start_len:
            source = _iter_pruned(
                charset, length, strict, idx_masks, full_mask, max_repeat, start_indices
            )
            start_indices = None
        elif strict or max_repeat is not None:
            source = _iter_pruned(
                charset, length, strict, idx_masks, full_mask, max_repeat, None
            )
        else:
            source = ("".join(c) for c in itertools.product(charset, repeat=length))

        for core in source:
            yield f"{prefix}{core}{suffix}"
            count += 1
            if limit is not None and count >= limit:
                return


def generate_random(
    min_len: int,
    max_len: int,
    groups: list[str],
    charset: str,
    strict: bool,
    char_masks: dict[str, int],
    full_mask: int,
    max_repeat: Optional[int],
    prefix: str,
    suffix: str,
    unique: bool,
    limit: Optional[int],
) -> Iterator[str]:
    """Yield cryptographically secure random passwords."""
    rng = secrets.SystemRandom()
    seen: set[str] = set()
    count = 0
    max_attempts_per_item = 1000

    while limit is None or count < limit:
        for _ in range(max_attempts_per_item):
            length = rng.randint(min_len, max_len)
            if strict:
                chars = [rng.choice(g) for g in groups]
                chars.extend(rng.choices(charset, k=length - len(groups)))
                rng.shuffle(chars)
                core = "".join(chars)
            else:
                core = "".join(rng.choices(charset, k=length))

            if max_repeat is not None and not passes_filters(
                core, False, char_masks, full_mask, max_repeat
            ):
                continue

            candidate = f"{prefix}{core}{suffix}"
            if unique:
                if candidate in seen:
                    continue
                seen.add(candidate)

            yield candidate
            count += 1
            break
        else:
            print(
                "Warning: stopped early because unique/filter constraints became too tight.",
                file=sys.stderr,
            )
            return


def parse_pattern(pattern: str, charset: str, special_chars: str) -> list[str]:
    """Parse Hashcat-style mask tokens: ?u ?l ?d ?s ?a and literal characters."""
    token_map = {
        "u": UPPER,
        "l": LOWER,
        "d": DIGITS,
        "s": special_chars,
        "a": charset,
        "?": "?",
    }
    pools: list[str] = []
    i = 0
    while i < len(pattern):
        if pattern[i] == "?" and i + 1 < len(pattern) and pattern[i + 1] in token_map:
            pools.append(token_map[pattern[i + 1]])
            i += 2
        else:
            pools.append(pattern[i])
            i += 1
    return pools


def generate_pattern(
    pattern: str,
    charset: str,
    special_chars: str,
    max_repeat: Optional[int],
    char_masks: dict[str, int],
    full_mask: int,
    limit: Optional[int],
) -> Iterator[str]:
    """Yield passwords matching a mask pattern (e.g. 'Pass?d?d?d?d?s')."""
    pools = parse_pattern(pattern, charset, special_chars)
    count = 0
    for combo in itertools.product(*pools):
        if max_repeat is not None and not passes_filters(
            combo, False, char_masks, full_mask, max_repeat
        ):
            continue
        yield "".join(combo)
        count += 1
        if limit is not None and count >= limit:
            return


def count_strict_for_length(class_sizes: list[int], length: int) -> int:
    """Exact count via inclusion-exclusion for passwords containing all active groups."""
    m = len(class_sizes)
    if length < m:
        return 0
    total = 0
    for mask in range(1 << m):
        excluded = bin(mask).count("1")
        included_sum = sum(class_sizes[i] for i in range(m) if not (mask & (1 << i)))
        term = included_sum ** length
        total += term if excluded % 2 == 0 else -term
    return total


def format_bytes(num_bytes: float) -> str:
    """Format byte size in human-readable decimal units up to QB."""
    units = ("B", "KB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB", "RB", "QB")
    val = float(num_bytes)
    for unit in units:
        if val < 1000.0 or unit == units[-1]:
            return f"{val:,.2f} {unit}"
        val /= 1000.0
    return f"{val:.2e} B"


def print_stats(
    min_len: int,
    max_len: int,
    groups: list[str],
    charset: str,
    strict: bool,
    prefix: str,
    suffix: str,
) -> None:
    """Print exact combinatorics, entropy, and storage estimates."""
    base = len(charset)
    class_sizes = [len(g) for g in groups]
    extra_len = len(prefix) + len(suffix)
    total_pwds = 0
    total_bytes = 0

    print(f"Active charset size : {base} chars ({len(groups)} groups: {class_sizes})")
    print(f"Length range        : {min_len}..{max_len} (strict={strict})")
    if extra_len:
        print(f"Fixed affixes       : prefix='{prefix}', suffix='{suffix}' (+{extra_len} chars)")
    print("-" * 72)
    print(f"{'Len':>4} | {'Combinations':>20} | {'Entropy':>10} | {'Est. Size (LF)':>18}")
    print("-" * 72)

    for length in range(min_len, max_len + 1):
        n = count_strict_for_length(class_sizes, length) if strict else base ** length
        b = n * (length + extra_len + 1)
        entropy = math.log2(n) if n > 0 else 0.0
        total_pwds += n
        total_bytes += b
        print(f"{length:>4} | {n:>20.4e} | {entropy:>7.2f} b | {format_bytes(b):>18}")

    total_entropy = math.log2(total_pwds) if total_pwds > 0 else 0.0
    print("-" * 72)
    print(f"Total combinations  : {total_pwds:.4e} (exact: {total_pwds:,})")
    print(f"Total entropy       : {total_entropy:.2f} bits")
    print(f"Est. raw file size  : {format_bytes(total_bytes)} ({total_bytes / 1e9:.4e} GB)")


def write_stream(
    passwords: Iterator[str],
    out: TextIO,
    buffer_size: int = 10000,
    show_progress: bool = False,
) -> int:
    """Write passwords in buffered chunks with optional progress reporting to stderr."""
    buf: list[str] = []
    total = 0
    start = time.monotonic()
    last_report = start

    for pwd in passwords:
        buf.append(pwd)
        total += 1
        if len(buf) >= buffer_size:
            out.write("\n".join(buf) + "\n")
            buf.clear()
            if show_progress:
                now = time.monotonic()
                if now - last_report >= 1.0:
                    rate = total / max(now - start, 1e-6)
                    print(
                        f"\rGenerated: {total:,} | Speed: {rate:,.0f} pwd/s",
                        end="",
                        file=sys.stderr,
                        flush=True,
                    )
                    last_report = now

    if buf:
        out.write("\n".join(buf) + "\n")
    out.flush()

    if show_progress:
        elapsed = max(time.monotonic() - start, 1e-6)
        print(
            f"\rGenerated: {total:,} | Elapsed: {elapsed:.2f}s | Avg: {total / elapsed:,.0f} pwd/s",
            file=sys.stderr,
        )
    return total


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Advanced Wordlist & Password Generator (8-15 chars, 94 ASCII chars, no spaces). "
            "Streams to stdout by default or saves to plain/.gz files."
        )
    )
    parser.add_argument("--min-len", type=int, default=8, help="Min length (default: 8).")
    parser.add_argument("--max-len", type=int, default=15, help="Max length (default: 15).")
    parser.add_argument(
        "--mode",
        choices=("sequential", "random", "pattern"),
        default="sequential",
        help="Generation mode (default: sequential).",
    )
    parser.add_argument(
        "--pattern",
        type=str,
        default=None,
        help="Mask for --mode pattern (?u upper, ?l lower, ?d digit, ?s special, ?a all).",
    )
    parser.add_argument("--no-strict", action="store_true", help="Disable requiring all active groups.")
    parser.add_argument("--no-upper", action="store_true", help="Exclude uppercase letters (A-Z).")
    parser.add_argument("--no-lower", action="store_true", help="Exclude lowercase letters (a-z).")
    parser.add_argument("--no-digits", action="store_true", help="Exclude digits (0-9).")
    parser.add_argument("--no-special", action="store_true", help="Exclude special characters.")
    parser.add_argument("--special-chars", type=str, default=None, help="Custom special characters.")
    parser.add_argument("--exclude", type=str, default="", help="Characters to exclude.")
    parser.add_argument(
        "--exclude-ambiguous",
        action="store_true",
        help="Exclude visually ambiguous chars (0, O, o, 1, l, I, |).",
    )
    parser.add_argument(
        "--max-repeat",
        type=int,
        default=None,
        help="Max identical consecutive characters allowed (e.g. 2 blocks 'AAA').",
    )
    parser.add_argument("--prefix", type=str, default="", help="Fixed prefix for each password.")
    parser.add_argument("--suffix", type=str, default="", help="Fixed suffix for each password.")
    parser.add_argument(
        "--resume",
        type=str,
        default=None,
        help="Resume sequential generation strictly after this core password.",
    )
    parser.add_argument(
        "--unique",
        action="store_true",
        help="Deduplicate passwords in --mode random (uses RAM proportional to --limit).",
    )
    parser.add_argument("--limit", type=int, default=None, help="Stop after N passwords.")
    parser.add_argument(
        "-o",
        "--output",
        type=str,
        default=None,
        help="Output path (auto-compresses with gzip if ending in .gz; default: stdout).",
    )
    parser.add_argument("--buffer-size", type=int, default=10000, help="Lines per write flush.")
    parser.add_argument("--progress", action="store_true", help="Show live speed on stderr.")
    parser.add_argument(
        "--stats",
        action="store_true",
        help="Only print exact combinatorics, entropy, and estimated file size.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    strict = not args.no_strict

    groups, charset = build_charsets(
        use_upper=not args.no_upper,
        use_lower=not args.no_lower,
        use_digits=not args.no_digits,
        use_special=not args.no_special,
        custom_special=args.special_chars,
        exclude_chars=args.exclude,
        exclude_ambiguous=args.exclude_ambiguous,
    )
    if not charset:
        print("Error: active character set is empty.", file=sys.stderr)
        return 2

    if args.min_len < 1 or args.max_len < args.min_len:
        print("Error: require 1 <= --min-len <= --max-len.", file=sys.stderr)
        return 2
    if args.mode != "pattern" and strict and args.min_len < len(groups):
        print(
            f"Error: --min-len must be at least {len(groups)} in strict mode.",
            file=sys.stderr,
        )
        return 2
    if args.limit is not None and args.limit < 1:
        print("Error: --limit must be a positive integer.", file=sys.stderr)
        return 2
    if args.max_repeat is not None and args.max_repeat < 1:
        print("Error: --max-repeat must be at least 1.", file=sys.stderr)
        return 2

    if args.stats:
        print_stats(
            args.min_len, args.max_len, groups, charset, strict, args.prefix, args.suffix
        )
        return 0

    char_masks, full_mask = build_char_masks(groups)
    special_pool = args.special_chars if args.special_chars is not None else SPECIAL

    if args.mode == "pattern":
        if not args.pattern:
            print("Error: --pattern is required when --mode pattern is used.", file=sys.stderr)
            return 2
        gen = generate_pattern(
            args.pattern, charset, special_pool, args.max_repeat, char_masks, full_mask, args.limit
        )
    elif args.mode == "random":
        gen = generate_random(
            args.min_len,
            args.max_len,
            groups,
            charset,
            strict,
            char_masks,
            full_mask,
            args.max_repeat,
            args.prefix,
            args.suffix,
            args.unique,
            args.limit,
        )
    else:
        if args.resume is not None:
            if not (args.min_len <= len(args.resume) <= args.max_len):
                print("Error: --resume length must be within [--min-len, --max-len].", file=sys.stderr)
                return 2
            if any(ch not in charset for ch in args.resume):
                print("Error: --resume contains characters outside the active charset.", file=sys.stderr)
                return 2
        gen = generate_sequential(
            args.min_len,
            args.max_len,
            charset,
            strict,
            char_masks,
            full_mask,
            args.max_repeat,
            args.prefix,
            args.suffix,
            args.resume,
            args.limit,
        )

    try:
        if args.output:
            if args.output.endswith(".gz"):
                with gzip.open(args.output, "wt", encoding="utf-8", newline="\n") as f:
                    write_stream(gen, f, args.buffer_size, args.progress)
            else:
                with open(args.output, "w", encoding="utf-8", newline="\n") as f:
                    write_stream(gen, f, args.buffer_size, args.progress)
        else:
            write_stream(gen, sys.stdout, args.buffer_size, args.progress)
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())