import streamlit as st
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding

# --- Configuration ---
DATA_FOLDER = "data"

# Ensure the data folder exists
if not os.path.exists(DATA_FOLDER):
    os.makedirs(DATA_FOLDER)

# --- Cryptography Logic (Adapted for Streamlit) ---

def derive_key(password: str, salt: bytes) -> bytes:
    """Derives a 32-byte key from the password using PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    return kdf.derive(password.encode())

def encrypt_data(text_data, filename, password):
    """Encrypts text and saves it to a file in the data folder."""
    try:
        # Convert text to bytes
        data_bytes = text_data.encode('utf-8')

        # Generate salt and IV
        salt = os.urandom(16)
        iv = os.urandom(16)

        # Derive key
        key = derive_key(password, salt)

        # Pad data
        padder = padding.PKCS7(128).padder()
        padded_data = padder.update(data_bytes) + padder.finalize()

        # Encrypt
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()

        # Save to file (Salt + IV + Ciphertext)
        filepath = os.path.join(DATA_FOLDER, filename)
        with open(filepath, 'wb') as f:
            f.write(salt + iv + ciphertext)
        
        return True, filepath
    except Exception as e:
        return False, str(e)

def decrypt_data(filename, password):
    """Reads a file from data folder, decrypts it, and returns the text."""
    filepath = os.path.join(DATA_FOLDER, filename)
    
    if not os.path.exists(filepath):
        return False, "File not found."

    try:
        with open(filepath, 'rb') as f:
            file_content = f.read()

        # Extract components
        salt = file_content[:16]
        iv = file_content[16:32]
        actual_ciphertext = file_content[32:]

        # Derive key
        key = derive_key(password, salt)

        # Decrypt
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded_data = decryptor.update(actual_ciphertext) + decryptor.finalize()

        # Unpad
        unpadder = padding.PKCS7(128).unpadder()
        data = unpadder.update(padded_data) + unpadder.finalize()

        return True, data.decode('utf-8')
    except ValueError:
        return False, "Incorrect password or corrupted file."
    except Exception as e:
        return False, str(e)

# --- Streamlit UI ---

st.set_page_config(page_title="Secure Vault", page_icon="🔒")

st.title("🔒 Personal Secure File Vault")
st.markdown("### CNS Mini Project | AES-256 Encryption Dashboard")

# Sidebar for navigation
choice = st.sidebar.radio("Select Action", ["Encrypt New Data", "Decrypt Existing File"])

# --- ENCRYPTION SECTION ---
if choice == "Encrypt New Data":
    st.subheader("📝 Encrypt Data")
    st.info("Enter text below. It will be encrypted and saved as a file.")

    # Inputs
    secret_text = st.text_area("Enter Text to Encrypt", height=150, placeholder="Type your confidential data here...")
    col1, col2 = st.columns(2)
    with col1:
        file_name_save = st.text_input("Filename to Save As", placeholder="e.g., secret.enc")
    with col2:
        pwd_encrypt = st.text_input("Set Password", type="password", key="enc_pass")

    # Action Button
    if st.button("Encrypt & Save"):
        if not secret_text or not file_name_save or not pwd_encrypt:
            st.warning("Please fill in all fields.")
        else:
            success, msg = encrypt_data(secret_text, file_name_save, pwd_encrypt)
            if success:
                st.success(f"✅ File successfully saved at: {msg}")
                st.balloons()
            else:
                st.error(f"Encryption Failed: {msg}")

# --- DECRYPTION SECTION ---
elif choice == "Decrypt Existing File":
    st.subheader("🔓 Decrypt Data")
    
    # Helper to show available files
    files = os.listdir(DATA_FOLDER)
    if not files:
        st.warning("No files found in the 'data' folder yet.")
    
    # Inputs
    col1, col2 = st.columns(2)
    with col1:
        # user can type name or select from list if they prefer, let's stick to typing as requested
        # but showing list helps usability
        file_name_load = st.text_input("Enter Filename to Fetch", placeholder="e.g., secret.enc")
        if files:
            st.caption(f"Available files: {', '.join(files)}")
            
    with col2:
        pwd_decrypt = st.text_input("Enter Password", type="password", key="dec_pass")

    # Action Button
    if st.button("Decrypt & View"):
        if not file_name_load or not pwd_decrypt:
            st.warning("Please enter filename and password.")
        else:
            success, result = decrypt_data(file_name_load, pwd_decrypt)
            if success:
                st.success("✅ Decryption Successful!")
                st.text_area("Decrypted Content:", value=result, height=150, disabled=True)
            else:
                st.error(f"❌ Failed: {result}")

# Footer
st.markdown("---")
st.markdown("*Secure AES-256 Implementation using Python Cryptography Library*")