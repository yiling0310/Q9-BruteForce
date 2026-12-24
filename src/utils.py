import hashlib
from pathlib import Path

# Question 9 configuration
FILE_SIZE = 128

# Person 1 information
PERSON1_NAME = "Person 1 Name"
PERSON1_STUDENT_ID = "Person 1 Student ID"
PERSON1_TARGET = "0" * 64

# Person 2 information
PERSON2_NAME = "Tan Yi Ling"
PERSON2_STUDENT_ID = "242UC244PD"
PERSON2_TARGET = "8" + ("0" * 63)


def build_input_file(name, student_id, nonce):
    nonce_text = f"{nonce:016x}"

    content = f"{name};{student_id};{nonce_text};"

    padding_length = FILE_SIZE - len(content)

    if padding_length < 0:
        raise ValueError("Input data exceeds 128 bytes.")

    content += "0" * padding_length

    data = content.encode("ascii")

    if len(data) != FILE_SIZE:
        raise ValueError(f"Invalid file size: {len(data)} bytes")

    return data


def calculate_sha256(data):
    return hashlib.sha256(data).hexdigest()


def save_input_file(data, output_path):
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    path.write_bytes(data)

    print(f"File saved: {path}")
    print(f"File size: {path.stat().st_size} bytes")