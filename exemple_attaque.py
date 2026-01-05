import socket
import hashlib
import os
from ecdsa import SigningKey, NIST192p
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad
from tkinter import *
from tkinter import filedialog, messagebox

PORT = 5000

# ===== ECDSA =====
sk = SigningKey.generate(curve=NIST192p)
vk = sk.verifying_key

# ===== AES =====
def aes_encrypt(data, key):
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return iv + cipher.encrypt(pad(data, 16))

# ===== GUI =====
def choose_pdf_to_sign():
    path = filedialog.askopenfilename(filetypes=[("PDF files", "*.pdf")])
    sign_entry.delete(0, END)
    sign_entry.insert(0, path)

def choose_pdf_to_send():
    path = filedialog.askopenfilename(filetypes=[("PDF files", "*.pdf")])
    send_entry.delete(0, END)
    send_entry.insert(0, path)

def send_attack():
    ip = ip_entry.get()
    pdf_sign = sign_entry.get()
    pdf_send = send_entry.get()

    if not os.path.exists(pdf_sign) or not os.path.exists(pdf_send):
        messagebox.showerror("Erreur", "Fichier introuvable")
        return

    #  signer PDF 1
    with open(pdf_sign, "rb") as f:
        data_signed = f.read()

    hash_signed = hashlib.sha256(data_signed).digest()
    signature = sk.sign(hash_signed)
    pub_key = vk.to_pem()

    #  chiffrer PDF 2 (différent)
    with open(pdf_send, "rb") as f:
        data_to_send = f.read()

    aes_key = get_random_bytes(16)
    encrypted_pdf = aes_encrypt(data_to_send, aes_key)

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect((ip, PORT))

        # PDF chiffré (modifié)
        s.send(str(len(encrypted_pdf)).encode())
        s.recv(1024)
        s.send(encrypted_pdf)

        # signature (PDF original)
        s.send(str(len(signature)).encode())
        s.recv(1024)
        s.send(signature)

        # clé publique
        s.send(str(len(pub_key)).encode())
        s.recv(1024)
        s.send(pub_key)

        # clé AES
        s.send(str(len(aes_key)).encode())
        s.recv(1024)
        s.send(aes_key)

        s.close()
        messagebox.showinfo(
            "Attaque envoyée",
            "PDF modifié envoyé\n→ Signature doit être INVALIDE"
        )

    except Exception as e:
        messagebox.showerror("Erreur", str(e))

# ===== INTERFACE =====
root = Tk()
root.title("Client Attaque - Signature invalide")

Label(root, text="Server IP").pack()
ip_entry = Entry(root)
ip_entry.pack()

Label(root, text="PDF à SIGNER").pack()
sign_entry = Entry(root, width=45)
sign_entry.pack()
Button(root, text="Choisir PDF à signer", command=choose_pdf_to_sign).pack(pady=5)

Label(root, text="PDF à ENVOYER (modifié)").pack()
send_entry = Entry(root, width=45)
send_entry.pack()
Button(root, text="Choisir PDF modifié", command=choose_pdf_to_send).pack(pady=5)

Button(
    root,
    text="Lancer attaque",
    command=send_attack,
    bg="red",
    fg="white"
).pack(pady=10)

root.mainloop()
