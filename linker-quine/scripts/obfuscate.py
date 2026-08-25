import sys

MAGIC = 0x54484F4D50534F4E


def encrypt(data):
    length = len(data)
    key = MAGIC ^ (length * 0x73)
    result = bytearray()
    for b in data:
        result.append(b ^ (key & 0xFF))
        key = key * 0x73 + 0x4F
    return bytes(result)


def main():
    with open(sys.argv[1], 'rb') as f:
        data = f.read()
    enc = encrypt(data)
    with open(sys.argv[2], 'w') as f:
        for i in range(0, len(enc), 12):
            chunk = enc[i:i+12]
            f.write("  " + ", ".join(f"0x{b:02x}" for b in chunk) + ",\n")


if __name__ == '__main__':
    main()
