
import numpy as np
from PIL import Image
import sys
import math
from pathlib import Path

def calculate_mse(original_path, stego_path):
    # Membaca gambar asli dan gambar hasil steganografi
    original = Image.open(original_path).convert("RGB")
    stego = Image.open(stego_path).convert("RGB")

    # Memastikan dimensi kedua gambar sama
    if original.size != stego.size:
        raise ValueError("Ukuran kedua gambar berbeda!")

    # Mengubah gambar menjadi array NumPy
    original_array = np.asarray(original, dtype=np.float64)
    stego_array = np.asarray(stego, dtype=np.float64)

    # Menghitung selisih kuadrat setiap piksel
    squared_error = (original_array - stego_array) ** 2

    # Menghitung MSE seluruh kanal RGB
    mse = np.mean(squared_error)

    # Menghitung PSNR sebagai metrik tambahan
    psnr = float("inf") if mse == 0 else 10 * math.log10(255**2 / mse)

    print("===== HASIL EVALUASI STEGANOGRAFI =====")
    print(f"Gambar asli : {original_path}")
    print(f"Gambar stego: {stego_path}")
    print(f"Dimensi     : {original.size}")
    print(f"MSE         : {mse:.8f}")

    if math.isinf(psnr):
        print("PSNR        : Infinity (identik)")
    else:
        print(f"PSNR        : {psnr:.4f} dB")

if __name__ == "__main__":
    if len(sys.argv) not in (1, 3):
        print("Penggunaan:")
        print("python evaluate_mse.py [<gambar_asli> <gambar_stego>]")
        sys.exit(1)

    project_dir = Path(__file__).resolve().parent
    original_path = Path(sys.argv[1]) if len(sys.argv) == 3 else project_dir / "input.png"
    stego_path = Path(sys.argv[2]) if len(sys.argv) == 3 else project_dir / "stego.png"

    calculate_mse(original_path, stego_path)
