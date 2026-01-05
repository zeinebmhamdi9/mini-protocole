import socket
import hashlib
import os
import sys
import time
from ecdsa import SigningKey, VerifyingKey, NIST192p, BadSignatureError
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from tkinter import *
from tkinter import filedialog, messagebox

PORT = 5000
BUFFER = 4096
SAVE_DIR = os.path.expanduser("~/fichierPDF")

os.makedirs(SAVE_DIR, exist_ok=True)

# ================== UTILS ==================
def recv_exact(conn, size):
    data = b""
    while len(data) < size:
        packet = conn.recv(size - len(data))
        if not packet:
            raise ConnectionError("Connexion interrompue")
        data += packet
    return data

def send_part(sock, data):
    sock.send(str(len(data)).encode())
    sock.recv(1024)
    sock.sendall(data)

def recv_part(conn):
    size = int(conn.recv(1024).decode())
    conn.send(b"OK")
    return recv_exact(conn, size)

# ================== CRYPTO ==================
def aes_encrypt(data, key):
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pad = 16 - len(data) % 16
    data += bytes([pad]) * pad
    return iv + cipher.encrypt(data)

def aes_decrypt(data, key):
    iv = data[:16]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted = cipher.decrypt(data[16:])
    pad = decrypted[-1]
    return decrypted[:-pad]

# ================== SERVER ==================
def run_server():
    print(" Server en écoute sur le port", PORT)

    s = socket.socket()
    s.bind(("", PORT))
    s.listen(5)

    #  SERVER TOUJOURS EN MARCHE
    while True:
        conn, addr = s.accept()
        print(" Connexion depuis", addr)

        try:
            encrypted_pdf = recv_part(conn)
            signature = recv_part(conn)
            pub_key_pem = recv_part(conn)
            aes_key = recv_part(conn)

            #  decrypt
            decrypted_pdf = aes_decrypt(encrypted_pdf, aes_key)

            #  verify
            hash_pdf = hashlib.sha256(decrypted_pdf).digest()
            vk = VerifyingKey.from_pem(pub_key_pem)

            try:
                vk.verify(signature, hash_pdf)

                filename = f"pdf_{int(time.time())}.pdf"
                path = os.path.join(SAVE_DIR, filename)

                with open(path, "wb") as f:
                    f.write(decrypted_pdf)

                print(" Signature valide — fichier accepté")
                print(" Stocké :", path)

            except BadSignatureError:
                print(" Signature invalide — attaque détectée")
                print(" Fichier rejeté")

        except Exception as e:
            print(" Erreur serveur :", e)

        finally:
            conn.close()
            print(" En attente d'un autre client...\n")

# ================== CLIENT ==================
def run_client():
    sk = SigningKey.generate(curve=NIST192p)
    vk = sk.verifying_key

    def browse():
        path = filedialog.askopenfilename(filetypes=[("PDF files", "*.pdf")])
        file_entry.delete(0, END)
        file_entry.insert(0, path)

    def send_file():
        server_ip = ip_entry.get()
        file_path = file_entry.get()

        if not os.path.exists(file_path):
            messagebox.showerror("Erreur", "PDF introuvable")
            return

        with open(file_path, "rb") as f:
            pdf_data = f.read()

        #  AES
        aes_key = get_random_bytes(16)
        encrypted_pdf = aes_encrypt(pdf_data, aes_key)

        #  Signature
        hash_pdf = hashlib.sha256(pdf_data).digest() 
        signature = sk.sign(hash_pdf)
        pub_key = vk.to_pem()

        try:
            sock = socket.socket()
            sock.connect((server_ip, PORT))

            send_part(sock, encrypted_pdf)
            send_part(sock, signature)
            send_part(sock, pub_key)
            send_part(sock, aes_key)

            sock.close()
            messagebox.showinfo("Succès", "PDF sécurisé envoyé")

        except Exception as e:
            messagebox.showerror("Erreur", str(e))

    # GUI
    root = Tk()
    root.title("Client - PDF sécurisé")

    Label(root, text="Server IP").pack()
    ip_entry = Entry(root)
    ip_entry.pack()

    Label(root, text="PDF").pack()
    file_entry = Entry(root, width=40)
    file_entry.pack()
    Button(root, text="Parcourir", command=browse).pack()

    Button(root, text="Envoyer PDF sécurisé", command=send_file).pack(pady=10)
    root.mainloop()

# ================== MAIN ==================
if len(sys.argv) != 2:
    print("Usage : python mini_protocole.py s | c")
    sys.exit(1)

if sys.argv[1] == "s":
    run_server()
elif sys.argv[1] == "c":
    run_client()
else:
    print("Argument invalide")
