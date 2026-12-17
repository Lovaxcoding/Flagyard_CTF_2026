from itertools import product

def candidates_even(target, c):
    res = []
    for x in range(256):
        v = ((((x * 2) & 0xff) ^ 0x76) + c) & 0xff
        v ^= x
        if v == target:
            res.append(x)
    return res

def key_from_b(b):
    k = []
    s = 0
    for bi in b:
        k.append(bi ^ ((s + 0x3b) & 0xff))
        s = (s + bi) & 0xff
    return bytes(k)

def recover_keys(shellcode):
    H = shellcode[:16]
    b = [0] * 16
    choices = []

    for i in range(8):
        b[2*i + 1] = H[2*i]
        choices.append(candidates_even(H[2*i + 1], 5 + i))

    keys = set()
    for combo in product(*choices):
        for i, x in enumerate(combo):
            b[2*i] = x
        keys.add(key_from_b(b).hex())

    return sorted(keys)

data = open("shellcode.bin", "rb").read()
for k in recover_keys(data):
    print(k)
