
import time
import os
from concurrent.futures import ProcessPoolExecutor, as_completed

from src.utils import (
    PERSON2_NAME,
    PERSON2_STUDENT_ID,
    PERSON2_TARGET,
    build_input_file,
    calculate_sha256,
    save_input_file
)


OUTPUT_FILE = "output/person2/Assign1InputFile2.txt"


def brute_force_chunk(args):
    """Search a section of nonce values."""

    start, end = args

    target_number = int(PERSON2_TARGET, 16)

    best = None

    for nonce in range(start, end):

        data = build_input_file(
            PERSON2_NAME,
            PERSON2_STUDENT_ID,
            nonce
        )

        hash_value = calculate_sha256(data)

        hash_number = int(hash_value, 16)

        distance = abs(hash_number - target_number)

        if best is None or distance < best[0]:

            best = (
                distance,
                nonce,
                hash_value,
                data
            )

    return best


def run_person2(loop_count):

    if loop_count <= 0:
        raise ValueError("Loop count must be positive.")

    if loop_count > 2**64:
        raise ValueError("Loop count exceeds 64-bit nonce space.")

    print("\n===== PERSON 2: BRUTE FORCE =====")
    print(f"Name: {PERSON2_NAME}")
    print(f"Student ID: {PERSON2_STUDENT_ID}")
    print(f"Target: {PERSON2_TARGET}")

    workers = os.cpu_count() or 1

    chunk_size = max(1, (loop_count + workers * 4 - 1)
                     // (workers * 4))

    chunks = [
        (start, min(start + chunk_size, loop_count))
        for start in range(0, loop_count, chunk_size)
    ]

    best_result = None

    start_time = time.perf_counter()

    with ProcessPoolExecutor(max_workers=workers) as executor:

        futures = [
            executor.submit(brute_force_chunk, chunk)
            for chunk in chunks
        ]

        completed = 0

        for future in as_completed(futures):

            result = future.result()
            completed += 1

            if (
                best_result is None
                or result[0] < best_result[0]
            ):
                best_result = result

            if completed % max(1, len(futures) // 10) == 0:
                print(
                    f"Progress: {completed}/{len(futures)} chunks"
                )

    elapsed_time = time.perf_counter() - start_time

    distance, best_nonce, best_hash, best_data = best_result

    print("\n===== BEST RESULT =====")
    print(f"Name: {PERSON2_NAME}")
    print(f"Student ID: {PERSON2_STUDENT_ID}")
    print(f"Nonce: {best_nonce:016x}")
    print(f"SHA-256: {best_hash}")
    print(f"Target: {PERSON2_TARGET}")
    print(f"Hash distance: {distance}")
    print(f"Total attempts: {loop_count}")
    print(f"Execution time: {elapsed_time:.4f} seconds")

    save_input_file(best_data, OUTPUT_FILE)

    print("==============================\n")


if __name__ == "__main__":
    while True:
        try:
            user_input = input(
                "Enter number of brute-force attempts: "
            )

            # Allow commas and spaces in the input
            loops = int(user_input.replace(",", "").replace(" ", ""))

            if loops <= 0:
                print("Please enter a number greater than 0.")
                continue

            run_person2(loops)
            break

        except ValueError:
            print("Invalid input! Please enter numbers only.")
