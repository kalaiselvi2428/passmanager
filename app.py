import os
import json
import base64
import secrets
import stat
from typing import Dict, Any
from getpass import getpass

import streamlit as st
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet, InvalidToken

# --- Config / filenames ---
MASTER_FILE = "master.json"           # stores salt and encrypted verifier
PASSWORD_FILE = "passwords.encrypted" # encrypted JSON blob
# Security params
SALT_SIZE = 16
KDF_ITERATIONS = 390000  # tune if needed

# --- Helpers ---


def set_file_private(path: str):
    """Set file permissions to user read/write only on POSIX."""
    try:
        if os.name == "posix" and os.path.exists(path):
            os.chmod(path, 0o600)
    except Exception:
        # best-effort only
        pass


def derive_fernet_key(password: str, salt: bytes, iterations: int = KDF_ITERATIONS) -> bytes:
    """
    Derive a 32-byte key from password+salt using PBKDF2-HMAC-SHA256 and return
    the base64 urlsafe-encoded key suitable for Fernet.
    """
    pw = password.encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    key = kdf.derive(pw)
    return base64.urlsafe_b64encode(key)


def create_master(new_pw: str):
    """Create master.json that stores salt and an encrypted verification token."""
    try:
        salt = secrets.token_bytes(SALT_SIZE)
        fernet_key = derive_fernet_key(new_pw, salt)
        f = Fernet(fernet_key)
        verifier_plain = b"pwm_verifier_v1"  # fixed known token
        verifier_enc = f.encrypt(verifier_plain).decode("utf-8")

        blob = {
            "version": 1,
            "salt": base64.b64encode(salt).decode("utf-8"),
            "kdf_iterations": KDF_ITERATIONS,
            "verifier": verifier_enc,
        }
        with open(MASTER_FILE, "w", encoding="utf-8") as fh:
            json.dump(blob, fh, indent=2)
        set_file_private(MASTER_FILE)
    except Exception as e:
        # In Streamlit run this will display an error; if running headless, raise
        try:
            st.error(f"Failed to create master password: {e}")
        except Exception:
            raise


def verify_master_password_try(password: str) -> bool:
    """Return True if password is correct (can decrypt verifier), False otherwise."""
    if not os.path.exists(MASTER_FILE):
        return False
    try:
        with open(MASTER_FILE, "r", encoding="utf-8") as fh:
            blob = json.load(fh)
        salt = base64.b64decode(blob["salt"])
        iterations = int(blob.get("kdf_iterations", KDF_ITERATIONS))
        verifier_enc = blob["verifier"].encode("utf-8")
        fernet_key = derive_fernet_key(password, salt, iterations)
        f = Fernet(fernet_key)
        # if this fails, password is wrong or file tampered
        verifier_plain = f.decrypt(verifier_enc)
        return verifier_plain == b"pwm_verifier_v1"
    except (InvalidToken, KeyError, ValueError, json.JSONDecodeError):
        return False
    except Exception:
        return False


def load_passwords_with_password(password: str) -> Dict[str, Any]:
    """
    Decrypt PASSWORD_FILE using key derived from password.
    Returns dict of passwords. If file missing, return {}.
    Raises InvalidToken if password is wrong for the file contents.
    """
    if not os.path.exists(MASTER_FILE):
        raise RuntimeError("Master not initialized.")
    with open(MASTER_FILE, "r", encoding="utf-8") as fh:
        blob = json.load(fh)
    salt = base64.b64decode(blob["salt"])
    iterations = int(blob.get("kdf_iterations", KDF_ITERATIONS))
    fernet_key = derive_fernet_key(password, salt, iterations)
    f = Fernet(fernet_key)

    if not os.path.exists(PASSWORD_FILE):
        return {}

    with open(PASSWORD_FILE, "rb") as fh:
        data = fh.read()
        if not data:
            return {}
        # decrypt or raise InvalidToken
        plaintext = f.decrypt(data)
        return json.loads(plaintext.decode("utf-8"))


def save_passwords_with_password(password: str, passwords: Dict[str, Any]):
    """Encrypt and save the passwords dict using key derived from master password."""
    if not os.path.exists(MASTER_FILE):
        raise RuntimeError("Master not initialized.")
    with open(MASTER_FILE, "r", encoding="utf-8") as fh:
        blob = json.load(fh)
    salt = base64.b64decode(blob["salt"])
    iterations = int(blob.get("kdf_iterations", KDF_ITERATIONS))
    fernet_key = derive_fernet_key(password, salt, iterations)
    f = Fernet(fernet_key)
    plaintext = json.dumps(passwords, indent=2).encode("utf-8")
    encrypted = f.encrypt(plaintext)
    with open(PASSWORD_FILE, "wb") as fh:
        fh.write(encrypted)
    set_file_private(PASSWORD_FILE)


# --- File encrypt/decrypt helpers using master password ---


def encrypt_bytes_with_master(password: str, data: bytes) -> bytes:
    """Return encrypted bytes (Fernet) derived from master password."""
    with open(MASTER_FILE, "r", encoding="utf-8") as fh:
        blob = json.load(fh)
    salt = base64.b64decode(blob["salt"])
    iterations = int(blob.get("kdf_iterations", KDF_ITERATIONS))
    key = derive_fernet_key(password, salt, iterations)
    f = Fernet(key)
    return f.encrypt(data)


def decrypt_bytes_with_master(password: str, token: bytes) -> bytes:
    """Return decrypted bytes; raises InvalidToken if wrong key or corrupted."""
    with open(MASTER_FILE, "r", encoding="utf-8") as fh:
        blob = json.load(fh)
    salt = base64.b64decode(blob["salt"])
    iterations = int(blob.get("kdf_iterations", KDF_ITERATIONS))
    key = derive_fernet_key(password, salt, iterations)
    f = Fernet(key)
    return f.decrypt(token)


# --- UI / Streamlit app ---


def inject_dark_mode():
    dark_css = """
    <style>
    body, .stApp {
        background-color: #0e1117;
        color: #e6eef8;
    }
    .css-1aumxhk, .css-12oz5g7 {
        background-color: #161b22 !important;
    }
    .st-bc { background-color: #161b22 !important; }
    input, .stTextInput>div>div>input, textarea {
        color: #e6eef8 !important;
        background-color: #0f1318 !important;
    }
    .stButton>button {
        background-color: #1f6feb !important;
        color: white !important;
    }
    </style>
    """
    try:
        st.markdown(dark_css, unsafe_allow_html=True)
    except Exception:
        pass


def main():
    st.set_page_config(page_title="🔐 Password Manager", layout="centered")
    inject_dark_mode()
    st.title("🔐 Encrypted Password Manager")

    # session state: store only authentication flag and current master pw in memory (volatile)
    if "authenticated" not in st.session_state:
        st.session_state.authenticated = False
    if "master_pw" not in st.session_state:
        st.session_state.master_pw = ""

    # --- Authentication UI ---
    if not st.session_state.authenticated:
        st.subheader("Login / Setup")

        if not os.path.exists(MASTER_FILE):
            st.info("First-time setup — create a master password (this will be used to encrypt your vault).")
            new_pw = st.text_input("New Master Password", type="password", key="newpw")
            confirm_pw = st.text_input("Confirm Master Password", type="password", key="confirmnewpw")
            if st.button("Create Master Password"):
                if not new_pw:
                    st.error("Master password cannot be empty.")
                elif new_pw != confirm_pw:
                    st.error("Passwords do not match.")
                else:
                    try:
                        create_master(new_pw)
                        # create empty encrypted password file
                        save_passwords_with_password(new_pw, {})
                        st.success("Master password created. Please log in.")
                    except Exception as e:
                        st.error(f"Failed to initialize vault: {e}")
        else:
            input_pw = st.text_input("Enter Master Password", type="password", key="loginpw")
            if st.button("Login"):
                try:
                    if verify_master_password_try(input_pw):
                        st.session_state.authenticated = True
                        st.session_state.master_pw = input_pw  # keep in memory only for this session
                        st.rerun()  # <-- fixed for modern Streamlit
                    else:
                        st.error("Incorrect master password.")
                except Exception as e:
                    st.error(f"Login error: {e}")

        return

    # --- Main app (authenticated) ---
    st.success("✅ Logged in")
    master_pw = st.session_state.master_pw
    try:
        passwords = load_passwords_with_password(master_pw)
    except InvalidToken:
        st.error("Decryption failed — possible wrong master password or file tampering.")
        # force logout
        if st.button("Logout"):
            st.session_state.authenticated = False
            st.session_state.master_pw = ""
            st.rerun()  # <-- fixed
        return
    except Exception as e:
        st.error(f"Failed to load vault: {e}")
        passwords = {}

    menu = st.sidebar.radio(
        "Menu",
        [
            "➕ Add Password",
            "📂 View All",
            "🔍 Search",
            "🗑 Delete",
            "⚙ Settings",
            "🔐 File Encrypt/Decrypt",
        ],
    )

    if menu == "➕ Add Password":
        st.subheader("Add New Password")
        website = st.text_input("Website (unique key)")
        username = st.text_input("Username / Email")
        pwd = st.text_input("Password", type="password")
        note = st.text_area("Notes (optional)")
        if st.button("Save"):
            if not website or not username or not pwd:
                st.error("Please fill Website, Username and Password.")
            else:
                passwords[website] = {"username": username, "password": pwd, "notes": note}
                try:
                    save_passwords_with_password(master_pw, passwords)
                    st.success("✅ Password saved.")
                except Exception as ex:
                    st.error(f"Failed to save: {ex}")

    elif menu == "📂 View All":
        st.subheader("Stored Passwords")
        if passwords:
            for site, creds in passwords.items():
                with st.expander(f"🌐 {site}"):
                    st.write("👤 Username:", creds.get("username", ""))
                    st.write("🔑 Password:", creds.get("password", ""))
                    st.write("📝 Notes:", creds.get("notes", ""))
        else:
            st.info("No passwords stored yet.")

    elif menu == "🔍 Search":
        st.subheader("Search by Website (substring match)")
        query = st.text_input("Search")
        if st.button("Search"):
            results = {k: v for k, v in passwords.items() if query.lower() in k.lower()}
            if results:
                for site, creds in results.items():
                    with st.expander(f"🌐 {site}"):
                        st.write("👤 Username:", creds.get("username", ""))
                        st.write("🔑 Password:", creds.get("password", ""))
                        st.write("📝 Notes:", creds.get("notes", ""))
            else:
                st.warning("No matching websites found.")

    elif menu == "🗑 Delete":
        st.subheader("Delete Password")
        site = st.text_input("Exact website key to delete")
        if st.button("Delete"):
            if site in passwords:
                confirm = st.text_input(f"Type DELETE to confirm deletion of '{site}'", key="confirm_delete")
                if confirm == "DELETE":
                    passwords.pop(site, None)
                    try:
                        save_passwords_with_password(master_pw, passwords)
                        st.success("Deleted successfully.")
                    except Exception as ex:
                        st.error(f"Failed to save after delete: {ex}")
                else:
                    st.error("Type 'DELETE' to confirm.")
            else:
                st.error("Website not found.")

    elif menu == "⚙ Settings":
        st.subheader("Settings / Account")
        if st.button("Logout"):
            st.session_state.authenticated = False
            st.session_state.master_pw = ""
            st.rerun()  # <-- fixed

        st.markdown("---")
        st.write("*Danger zone:*")
        if st.button("Export plaintext (danger!)"):
            confirm = st.text_input("Type EXPORT to confirm plaintext export", key="export_confirm")
            if confirm == "EXPORT":
                try:
                    out = "vault_export_plain.json"
                    with open(out, "w", encoding="utf-8") as fh:
                        json.dump(passwords, fh, indent=2)
                    set_file_private(out)
                    st.success(f"Exported plaintext vault to {out}")
                except Exception as e:
                    st.error(f"Failed to export: {e}")
            else:
                st.warning("Type EXPORT to confirm before exporting.")

        st.write("")
        st.write("To change master password, remove master.json and recreate with Init flow (coming soon).")

    elif menu == "🔐 File Encrypt/Decrypt":
        st.subheader("Encrypt a file with your master password (upload -> encrypt -> download)")
        st.markdown("*Encrypt*")
        uploaded_enc = st.file_uploader("Choose a file to encrypt (any type)", type=None, key="enc_uploader")
        enc_out_name = st.text_input("Output encrypted filename (suggested)", value="file.enc", key="enc_out_name")
        if uploaded_enc is not None:
            data = uploaded_enc.read()
            st.info(f"Uploaded {uploaded_enc.name} ({len(data)} bytes)")
            if st.button("Encrypt & Prepare Download", key="encrypt_btn"):
                try:
                    encrypted_bytes = encrypt_bytes_with_master(master_pw, data)
                    st.success("Encryption successful. Click below to download encrypted file.")
                    st.download_button(
                        label="Download Encrypted File",
                        data=encrypted_bytes,
                        file_name=enc_out_name or (uploaded_enc.name + ".enc"),
                        mime="application/octet-stream",
                        key="download_enc",
                    )
                except Exception as e:
                    st.error(f"Encryption failed: {e}")

        st.markdown("---")
        st.markdown("*Decrypt*")
        st.markdown("Upload a file that was encrypted using this app (Fernet with your master password).")
        uploaded_dec = st.file_uploader("Choose encrypted file to decrypt", type=None, key="dec_uploader")
        dec_out_name = st.text_input("Output decrypted filename (suggested)", value="file.dec", key="dec_out_name")
        if uploaded_dec is not None:
            token = uploaded_dec.read()
            st.info(f"Uploaded {uploaded_dec.name} ({len(token)} bytes)")
            if st.button("Decrypt & Prepare Download", key="decrypt_btn"):
                try:
                    decrypted_bytes = decrypt_bytes_with_master(master_pw, token)
                    st.success("Decryption successful. Click below to download decrypted file.")
                    st.download_button(
                        label="Download Decrypted File",
                        data=decrypted_bytes,
                        file_name=dec_out_name or uploaded_dec.name.replace(".enc", ".dec"),
                        mime="application/octet-stream",
                        key="download_dec",
                    )
                except InvalidToken:
                    st.error("Decryption failed: wrong master password or corrupted file.")
                except Exception as e:
                    st.error(f"Decryption failed: {e}")

    # small footer
    st.markdown("---")
    st.caption(
        "Passwords and files are encrypted on the browser/server using a key derived from your master password (PBKDF2 -> Fernet). "
        "Keep a safe backup of the files and do not share the master password."
    )


if __name__ == "__main__":
    # When running with `streamlit run` the script is executed top-level; calling main() is fine.
    try:
        main()
    except Exception as exc:
        # If something unexpected still crashes, print a friendly message in terminal and in Streamlit UI (if possible).
        try:
            st.error(f"Unexpected error in app: {exc}")
        except Exception:
            print("Unexpected error in app:", exc)
        raise
