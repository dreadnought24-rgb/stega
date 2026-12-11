
from PIL import Image
import numpy as np

# Membuat gambar RGB 10x10
width = 20
height = 20

# Membuat pola warna agar setiap piksel memiliki variasi
pixels = np.zeros((height, width, 3), dtype=np.uint8)

for y in range(height):
    for x in range(width):
        pixels[y, x] = [
            (x * 25) % 256,
            (y * 25) % 256,
            ((x + y) * 15) % 256
        ]

image = Image.fromarray(pixels, "RGB")
image.save("input.png")

print("Gambar berhasil dibuat!")
print("Ukuran:", image.size)
print("Mode:", image.mode)
