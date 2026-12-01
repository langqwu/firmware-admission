import base64
import re
import sys

text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
tokens = [
    base64.b64decode(value).decode()
    for value in re.findall(r'Token[1-4]=decodeBase64\("([^"]*)"\)', text)
]
if len(tokens) != 4:
    raise SystemExit(f"expected 4 tokens, got {len(tokens)}")

parts = [
    "".join(token[index] for index in range(32) if index % 4 == key)
    for key, token in enumerate(tokens)
]
print("".join(parts[index % 4][index // 4] for index in range(32)))
