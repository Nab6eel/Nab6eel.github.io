---
title: 'dpyAesCrypt.py: pyAesCrypt Brute-Force Tool'
description: Multithreaded Python tool that runs a wordlist against .aes files encrypted with pyAesCrypt, with password length filtering, progress and ETA reporting, and optional automatic decryption.
date: 2025-08-01
last_modified_at: 2026-10-24
categories:
- Tools
tags:
- python
- cryptography
- aes
- brute-force
- wordlist
- pyaescrypt
- cli
author: Nab6eel
layout: post
icon: fas fa-key
github_stats:
  stars: 18
  forks: 4
---

## Overview

**dpyAesCrypt.py** is a personal project: a multithreaded Python brute-force tool for `.aes` files encrypted with the pyAesCrypt library. It tests passwords from a wordlist, filters candidates by password length, shows live progress with an ETA, and optionally decrypts the file once a matching password is found.

It is intended for authorized recovery testing on files you own or have explicit permission to test.

**Repository:** [Nab6eel/dpyAesCrypt.py](https://github.com/Nab6eel/dpyAesCrypt.py) (Apache-2.0)

## How it works

- Validates that the target begins with a pyAesCrypt magic header (`AES` or `pyAesCrypt`).
- Loads a wordlist and pushes candidate passwords into a worker queue.
- Worker threads call `pyAesCrypt.decryptStream` with the candidate password, writing to the null device to test the password without creating output files.
- A shared stop flag halts the remaining workers when the correct password is found.
- A progress thread redraws a 30-character bar with percentage, elapsed/total attempts, and ETA once per second.
- On success, the password is printed and the user is prompted to decrypt the file to the original filename with `.aes` removed.

Because pyAesCrypt is designed to make password guesses costly, the tool is only practical for short passwords and small wordlists. Expected runtime grows with password length and thread count.

## Installation

```bash
git clone https://github.com/Nab6eel/dpyAesCrypt.py.git
cd dpyAesCrypt.py
pip install pyAesCrypt termcolor
```

## Usage

```bash
python3 dpyAesCrypt.py <file> <wordlist> [options]
```

| Option | Default | Description |
| --- | --- | --- |
| `-t`, `--threads` | `10` | Number of worker threads |
| `-b`, `--buffer` | `65536` | Buffer size in bytes (64 KiB) |
| `-l`, `--length` | unrestricted | Password length range in `start:end` form (for example `1:6`) |
| `-v`, `--verbose` | off | Print each password as it is tried |

## Examples

Basic run with a wordlist:

```bash
python3 dpyAesCrypt.py secret.aes wordlist.txt
```

Increase concurrency and restrict candidates to short passwords:

```bash
python3 dpyAesCrypt.py secret.aes rockyou.txt -t 50 -l 1:6
```

Show every attempt for a small custom wordlist:

```bash
python3 dpyAesCrypt.py secret.aes short.txt -t 4 -v
```

When a password matches, the tool prompts `Decrypt the file now? (y/n):`; answering `y` writes the decrypted file next to the input.

> **Authorized use only.** Unauthorized access to encrypted data is illegal. Use this tool only on systems and files you own or have explicit permission to test.

## References

- [dpyAesCrypt.py repository](https://github.com/Nab6eel/dpyAesCrypt.py)
- [pyAesCrypt](https://pypi.org/project/pyAesCrypt/)
