"""QR codes for user links and WireGuard .conf files (roadmap phase 13). Pure Python, no extra package.

Byte mode, versions 1-40, error correction L/M/Q/H, automatic mask choice by the standard penalty rules
(ISO/IEC 18004). Output as a module matrix, SVG, PNG (Pillow) or terminal text.

    m = encode("vless://...")            # list of rows of bools (True = dark)
    svg = to_svg(m); png_bytes = to_png(m); print(to_text(m))

Steps follow Project Nayuki's QR Code generator (MIT, see THIRD_PARTY.md).
"""

ECL = {"L": 0, "M": 1, "Q": 2, "H": 3}
_FORMAT_BITS = {"L": 1, "M": 0, "Q": 3, "H": 2}
ECC_PER_BLOCK = (
    (-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30,
     30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    (-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28,
     28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28),
    (-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30,
     30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    (-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30,
     30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
)
NUM_BLOCKS = (
    (-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18,
     19, 19, 20, 21, 22, 24, 25),
    (-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31,
     33, 35, 37, 38, 40, 43, 45, 47, 49),
    (-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40,
     43, 45, 48, 51, 53, 56, 59, 62, 65, 68),
    (-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48,
     51, 54, 57, 60, 63, 66, 70, 74, 77, 81),
)


class QrError(ValueError):
    pass


# --------------------------------------------------------------------------- sizes

def _raw_modules(ver):
    result = (16 * ver + 128) * ver + 64
    if ver >= 2:
        num_align = ver // 7 + 2
        result -= (25 * num_align - 10) * num_align - 55
        if ver >= 7:
            result -= 36
    return result


def _data_codewords(ver, ecl):
    e = ECL[ecl]
    return _raw_modules(ver) // 8 - ECC_PER_BLOCK[e][ver] * NUM_BLOCKS[e][ver]


def _align_positions(ver):
    if ver == 1:
        return []
    num = ver // 7 + 2
    step = (ver * 8 + num * 3 + 5) // (num * 4 - 4) * 2
    size = ver * 4 + 17
    return [6] + [size - 7 - i * step for i in range(num - 1)][::-1]


# --------------------------------------------------------------------------- Reed-Solomon

def _gf_mul(x, y):
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree):
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data, divisor):
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


def _add_ecc(data, ver, ecl):
    e = ECL[ecl]
    num_blocks, block_ecc = NUM_BLOCKS[e][ver], ECC_PER_BLOCK[e][ver]
    raw = _raw_modules(ver) // 8
    short_blocks = num_blocks - raw % num_blocks
    short_len = raw // num_blocks
    divisor = _rs_divisor(block_ecc)
    blocks, k = [], 0
    for i in range(num_blocks):
        dat = data[k:k + short_len - block_ecc + (0 if i < short_blocks else 1)]
        k += len(dat)
        ecc = _rs_remainder(dat, divisor)
        if i < short_blocks:
            dat = dat + [None]
        blocks.append(dat + ecc)
    out = []
    for i in range(len(blocks[0])):
        for j, block in enumerate(blocks):
            if i != short_len - block_ecc or j >= short_blocks:
                out.append(block[i])
    return out


# --------------------------------------------------------------------------- matrix

class _Matrix:
    def __init__(self, ver):
        self.ver = ver
        self.size = ver * 4 + 17
        self.mod = [[False] * self.size for _ in range(self.size)]
        self.fn = [[False] * self.size for _ in range(self.size)]

    def set_fn(self, x, y, dark):
        self.mod[y][x] = dark
        self.fn[y][x] = True

    def draw_function_patterns(self):
        n = self.size
        for i in range(n):
            self.set_fn(6, i, i % 2 == 0)
            self.set_fn(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < n and 0 <= y < n:
                        d = max(abs(dx), abs(dy))
                        self.set_fn(x, y, d not in (2, 4))
        pos = _align_positions(self.ver)
        last = len(pos) - 1
        for i, a in enumerate(pos):
            for j, b in enumerate(pos):
                if (i == 0 and j == 0) or (i == 0 and j == last) or (i == last and j == 0):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set_fn(a + dx, b + dy, max(abs(dx), abs(dy)) != 1)
        self.draw_format("M", 0)        # placeholder, overwritten after the mask is chosen
        if self.ver >= 7:
            rem = self.ver
            for _ in range(12):
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
            bits = self.ver << 12 | rem
            for i in range(18):
                dark = (bits >> i) & 1 == 1
                a, b = n - 11 + i % 3, i // 3
                self.set_fn(a, b, dark)
                self.set_fn(b, a, dark)

    def draw_format(self, ecl, mask):
        data = _FORMAT_BITS[ecl] << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        n = self.size
        bit = lambda i: (bits >> i) & 1 == 1   # noqa: E731
        for i in range(6):
            self.set_fn(8, i, bit(i))
        self.set_fn(8, 7, bit(6))
        self.set_fn(8, 8, bit(7))
        self.set_fn(7, 8, bit(8))
        for i in range(9, 15):
            self.set_fn(14 - i, 8, bit(i))
        for i in range(8):
            self.set_fn(n - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.set_fn(8, n - 15 + i, bit(i))
        self.set_fn(8, n - 8, True)

    def draw_codewords(self, data):
        n, i = self.size, 0
        right = n - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(n):
                for j in range(2):
                    x = right - j
                    upward = ((right + 1) & 2) == 0
                    y = n - 1 - vert if upward else vert
                    if not self.fn[y][x] and i < len(data) * 8:
                        self.mod[y][x] = (data[i >> 3] >> (7 - (i & 7))) & 1 == 1
                        i += 1
            right -= 2

    def apply_mask(self, mask):
        f = (lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
             lambda x, y: (x + y) % 3 == 0, lambda x, y: (x // 3 + y // 2) % 2 == 0,
             lambda x, y: x * y % 2 + x * y % 3 == 0, lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
             lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0)[mask]
        for y in range(self.size):
            for x in range(self.size):
                if not self.fn[y][x] and f(x, y):
                    self.mod[y][x] = not self.mod[y][x]

    def penalty(self):
        n, m, score = self.size, self.mod, 0

        def finder_like(run):
            core = run[1] > 0 and run[2] == run[4] == run[5] == run[1] and run[3] == run[1] * 3
            return ((1 if core and run[0] >= run[1] * 4 and run[6] >= run[1] else 0)
                    + (1 if core and run[6] >= run[1] * 4 and run[0] >= run[1] else 0))

        def line_score(get):
            total = 0
            color, run_len, history = False, 0, [0] * 7
            for i in range(n):
                if get(i) == color:
                    run_len += 1
                    if run_len == 5:
                        total += 3
                    elif run_len > 5:
                        total += 1
                else:
                    if history[0] == 0:
                        run_len += n
                    history = [run_len] + history[:-1]
                    if not color:
                        total += finder_like(history) * 40
                    color, run_len = get(i), 1
            # terminate
            if color:
                if history[0] == 0:
                    run_len += n
                history = [run_len] + history[:-1]
                run_len = 0
            run_len += n
            if history[0] == 0:
                run_len += n
            history = [run_len] + history[:-1]
            total += finder_like(history) * 40
            return total

        for y in range(n):
            score += line_score(lambda i, y=y: m[y][i])
        for x in range(n):
            score += line_score(lambda i, x=x: m[i][x])
        for y in range(n - 1):
            for x in range(n - 1):
                c = m[y][x]
                if c == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    score += 3
        dark = sum(sum(row) for row in m)
        total = n * n
        k = (abs(dark * 20 - total * 10) + total - 1) // total - 1
        score += k * 10
        return score


# --------------------------------------------------------------------------- public

def _bits(value, length):
    return [(value >> i) & 1 for i in range(length - 1, -1, -1)]


def encode(data, ecl="M", min_version=1, max_version=40, mask=None, boost=True):
    """Matrix (list of rows, True = dark) for data (str is UTF-8 encoded)."""
    if ecl not in ECL:
        raise QrError("error correction must be L, M, Q or H")
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    for ver in range(min_version, max_version + 1):
        count_bits = 8 if ver <= 9 else 16
        used = 4 + count_bits + len(raw) * 8
        if used <= _data_codewords(ver, ecl) * 8 and len(raw) < (1 << count_bits):
            break
    else:
        raise QrError(f"too much data for a QR code ({len(raw)} bytes)")
    if boost:
        for better in ("M", "Q", "H"):
            if ECL[better] > ECL[ecl] and used <= _data_codewords(ver, better) * 8:
                ecl = better
    bits = _bits(0b0100, 4) + _bits(len(raw), count_bits)
    for b in raw:
        bits += _bits(b, 8)
    capacity = _data_codewords(ver, ecl) * 8
    bits += [0] * min(4, capacity - len(bits))
    bits += [0] * ((8 - len(bits) % 8) % 8)
    pad = 0xEC
    while len(bits) < capacity:
        bits += _bits(pad, 8)
        pad ^= 0xEC ^ 0x11
    codewords = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    allwords = _add_ecc(codewords, ver, ecl)
    mx = _Matrix(ver)
    mx.draw_function_patterns()
    mx.draw_codewords(allwords)
    if mask is None:
        best, best_score = 0, None
        for candidate in range(8):
            mx.apply_mask(candidate)
            mx.draw_format(ecl, candidate)
            s = mx.penalty()
            if best_score is None or s < best_score:
                best, best_score = candidate, s
            mx.apply_mask(candidate)
        mask = best
    mx.apply_mask(mask)
    mx.draw_format(ecl, mask)
    return mx.mod


def to_text(matrix, border=2, dark_terminal=True):
    """Terminal text with half blocks (two rows per line).

    dark_terminal=True (Windows console, most Linux terminals): light modules and the quiet zone are drawn as
    blocks, so the code shows dark-on-light like on paper. False is for terminals with a light background."""
    n = len(matrix)

    def lit(x, y):
        dark = 0 <= x < n and 0 <= y < n and matrix[y][x]
        if y >= n + border:
            return False          # padding row of an odd height, not part of the code
        return not dark if dark_terminal else dark

    lines = []
    for y in range(-border, n + border, 2):
        line = ""
        for x in range(-border, n + border):
            top, bottom = lit(x, y), lit(x, y + 1)
            line += "\u2588" if top and bottom else "\u2580" if top else "\u2584" if bottom else " "
        lines.append(line)
    return "\n".join(lines)


def to_svg(matrix, scale=8, border=4):
    n = len(matrix)
    size = (n + 2 * border) * scale
    path = "".join(f"M{(x + border) * scale},{(y + border) * scale}h{scale}v{scale}h-{scale}z"
                   for y in range(n) for x in range(n) if matrix[y][x])
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 {size} {size}">'
            f'<rect width="100%" height="100%" fill="#fff"/><path d="{path}" fill="#000"/></svg>')


def to_image(matrix, scale=6, border=4):
    """Pillow image (black on white)."""
    from PIL import Image
    n = len(matrix)
    img = Image.new("1", (n + 2 * border, n + 2 * border), 1)
    px = img.load()
    for y in range(n):
        for x in range(n):
            if matrix[y][x]:
                px[x + border, y + border] = 0
    return img.resize(((n + 2 * border) * scale,) * 2, Image.NEAREST)


def to_png(matrix, scale=6, border=4):
    import io
    buf = io.BytesIO()
    to_image(matrix, scale, border).save(buf, "PNG")
    return buf.getvalue()


def fits(data, ecl="L"):
    """True when data fits in one QR code."""
    try:
        encode(data, ecl=ecl, boost=False)
        return True
    except QrError:
        return False
