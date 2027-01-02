# Q9: Brute Force Hashing (SHA-256)

Cryptography Assignment, Tutorial Group TT9L

| Person | Name | Student ID | Code | Target hash |
|---|---|---|---|---|
| 1 | NUR ALISHA DAMIA BINTI SHAMSUL ANUAR | 242UC244S4 | `src/person1.c` | closest to `0x000...0` |
| 2 | Tan Yi Ling | 242UC244PD | `src/person2.c` | closest to `0x800...0` |

## What the programs do

Each program changes the nonce in a 128-byte file, hashes the file with SHA-256, and keeps the best nonce.

File format: `Name;StudentID;Nonce;000...0` (the nonce is 16 hex characters, which is 8 bytes).

Features:
- The user chooses the number of attempts.
- A timer shows the time spent.
- The best nonce is displayed.
- Multiple CPU threads are used, and each thread hashes 8 nonces at a time (SIMD).

## Requirements

- Windows with MinGW-w64 `gcc`
- OpenSSL (only to check the result)

## Compile

Open a terminal in the main project folder (not inside `src`):

```powershell
gcc -O3 -mavx2 src/person1.c -o person1.exe
gcc -O3 -mavx2 src/person2.c -o person2.exe
```

If you get `Illegal instruction` when running, compile again without `-mavx2`.

Linux: add `-pthread` to the commands.

## Run

```powershell
.\person1.exe
.\person2.exe
```

Enter the number of attempts, then the start nonce in hex (press Enter for 0).

You can also type them in one line: `.\person2.exe <attempts> [start_nonce_hex] [threads]`

```powershell
.\person2.exe 100000000
.\person2.exe 100000000 0000000005f5e100
```

The second command continues after the first 100,000,000 nonces.

## Input and output

| Person | Input | Output |
|---|---|---|
| 1 | `input/person1_input.txt` | `output/person1/Assign1InputFile1.txt` |
| 2 | `input/person2_input.txt` | `output/person2/Assign1InputFile2.txt` |

- The output file is replaced only when a better result is found.
- Person 1 also saves the next start nonce in `output/person1/progress.txt`.

## Check the result

```powershell
openssl sha256 output/person1/Assign1InputFile1.txt
openssl sha256 output/person2/Assign1InputFile2.txt
```

Each file must be exactly 128 bytes.