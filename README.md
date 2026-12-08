# Wordlist & Password Generator (8–15 chars, 94 Printable ASCII)

> **Disclaimer:** This wordlist generator is strictly for **simulation, educational research, and authorized security testing**. The author assumes **no liability** for any misuse or unauthorized activity. See [Disclaimer & Limitation of Liability](#disclaimer--limitation-of-liability) below.

A zero-dependency **Python 3** CLI tool for generating strong passwords or streaming wordlists of length **8 to 15 characters** over the **94 printable ASCII characters (excluding spaces)**.

Because storing an exhaustive 8–15 character wordlist is physically impossible (\~5.10–6.39 Quettabytes), this tool streams directly to `stdout` for piping (`|`) or writes bounded and/or gzip-compressed (`.gz`) files on demand.

## Key Features

* **Standard 94-character printable ASCII pool (no spaces):** 26 uppercase (`A–Z`), 26 lowercase (`a–z`), 10 digits (`0–9`), and 32 standard ASCII special characters.

* **3 Generation Modes (`--mode`):**

  * `sequential`: Lexicographic brute-force streaming with instant $O(L)$ prefix pruning and `--resume` support.

  * `random`: Cryptographically secure random generation (`secrets.SystemRandom`) with optional `--unique` deduplication.

  * `pattern`: Hashcat-style mask generation (`?u`, `?l`, `?d`, `?s`, `?a`).

* **Password Quality Controls:**

  * **Strict mode enabled by default** (requires at least 1 character from every active character class).

  * Consecutive repeat limit (`--max-repeat`), ambiguous character filtering (`--exclude-ambiguous`: `0 O o 1 l I |`), custom special characters (`--special-chars`), and fixed affixes (`--prefix`, `--suffix`).

* **Exact Combinatorics & Entropy (`--stats`):** Calculates exact combination counts (via Inclusion-Exclusion), Shannon entropy in bits, and raw file size estimates before generating anything.

* **Flexible Output:** Streams to `stdout` by default, writes plain text files, or automatically compresses with `gzip` when the output filename ends with `.gz`.

## Requirements

* Python **3.10+** (standard library only — no `pip install` required).

## Quick Start

```
git clone https://github.com/Love-or-tire/wordlist-generator.git
cd wordlist-generator
python3 wordlist_generator.py --help

```

## Usage Examples

### 1. Inspect Combinatorics, Entropy, and Storage Estimates

```
python3 wordlist_generator.py --stats

```

### 2. Sequential Mode (Default: 8–15 chars, all 4 classes required)

```
# Preview the first 20 passwords
python3 wordlist_generator.py --limit 20

# Exclude passwords with more than 2 identical consecutive characters
python3 wordlist_generator.py --max-repeat 2 --limit 20

# Resume immediately after a previously generated password
python3 wordlist_generator.py --resume "AAAAAa0%" --limit 10

```

### 3. Cryptographically Secure Random Mode

```
# Generate 10 strong 12–15 char passwords without ambiguous characters
python3 wordlist_generator.py --mode random --min-len 12 --max-len 15 --exclude-ambiguous --limit 10

# Generate 100,000 unique random passwords compressed directly to .gz
python3 wordlist_generator.py --mode random --unique --limit 100000 --progress -o sample.txt.gz

```

### 4. Mask / Pattern Mode

Supported mask tokens for `--pattern`:

| Token | Meaning | Pool Size | 
| ----- | ----- | ----- | 
| `?u` | Uppercase letters (`A–Z`) | 26 | 
| `?l` | Lowercase letters (`a–z`) | 26 | 
| `?d` | Digits (`0–9`) | 10 | 
| `?s` | Standard special characters (or `--special-chars`) | 32 | 
| `?a` | All active characters | 94 | 
| `??` | Literal `?` character | 1 | 

Example:

```
# Generate Admin + 4 digits + 1 special character
python3 wordlist_generator.py --mode pattern --pattern "Admin?d?d?d?d?s" --limit 20

```

### 5. Pipe Directly Without Disk Storage

```
python3 wordlist_generator.py --max-repeat 2 | head -n 50

```

## CLI Reference

| Flag | Default | Description | 
| ----- | ----- | ----- | 
| `--min-len` / `--max-len` | `8` / `15` | Minimum and maximum password length | 
| `--mode` | `sequential` | Generation mode: `sequential`, `random`, or `pattern` | 
| `--pattern` | `None` | Mask pattern for `--mode pattern` | 
| `--no-strict` | `False` | Disable requiring at least 1 character from each active class | 
| `--no-upper` / `--no-lower` / `--no-digits` / `--no-special` | `False` | Exclude the corresponding character class | 
| `--special-chars` | 32 ASCII symbols | Custom set of special characters | 
| `--exclude` | `""` | Explicit characters to exclude | 
| `--exclude-ambiguous` | `False` | Exclude visually ambiguous characters (`0`, `O`, `o`, `1`, `l`, `I`, `|`) | 
| `--max-repeat` | `None` | Maximum identical consecutive characters allowed | 
| `--prefix` / `--suffix` | `""` | Fixed prefix / suffix added to every generated string | 
| `--resume` | `None` | Resume `sequential` mode strictly after this core string | 
| `--unique` | `False` | Deduplicate outputs in `random` mode | 
| `--limit` | `None` | Stop after generating `N` passwords | 
| `-o`, `--output` | `stdout` | Output file path (auto-gzips if ending in `.gz`) | 
| `--progress` | `False` | Print live generation count and speed (`pwd/s`) to `stderr` | 
| `--stats` | `False` | Print exact combinatorics, entropy, and size estimates only | 

## Password Space Scale (8–15 chars, 94 ASCII)

| Mode | Total Combinations | Entropy | Estimated Raw Size (LF) | 
| ----- | ----- | ----- | ----- | 
| All 4 classes required (`strict`) | $\approx 3.19 \times 10^{29}$ | \~98.01 bits | \~5.10 Quettabytes ($5.10 \times 10^{21}$ GB) | 
| Unrestricted (`--no-strict`) | $\approx 4.00 \times 10^{29}$ | \~98.33 bits | \~6.39 Quettabytes ($6.39 \times 10^{21}$ GB) | 

Because an exhaustive wordlist far exceeds physical storage capacity and GitHub's file limits (100 MB per tracked file, 2 GB per release asset), this repository provides the streaming generator script rather than pre-built dictionary files.

## Disclaimer & Limitation of Liability

This wordlist and password generator is provided **strictly for simulation, educational research, cryptography analysis, and authorized security testing** on systems you own or have explicit written permission to test.

This software is provided **"AS IS"**, without warranty of any kind, express or implied. The author and contributors **assume no responsibility or liability** for any misuse, unauthorized access, data loss, or damages resulting directly or indirectly from the use of this tool. Users are solely responsible for complying with all applicable local, national, and international laws.