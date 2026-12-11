pip install pillow numpy cryptography

python -m venv venv

.\venv\Scripts\Activate.ps1

python main.py encode --input input.png --output stego.png --message "Hello, ini pengujian IDMS." --password "KunciRahasia123!"

python main.py decode --input stego.png --password "KunciRahasia123!"
