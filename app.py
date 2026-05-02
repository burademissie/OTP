import base64
import secrets
from typing import Tuple

import streamlit as st


st.set_page_config(page_title="One-Time Pad Demo", page_icon="🔐", layout="wide")


def text_to_bytes(value: str) -> bytes:
    """Encode plain text as UTF-8 bytes."""
    return value.encode("utf-8")


def bytes_to_text(value: bytes) -> str:
    """Decode UTF-8 bytes back to plain text."""
    return value.decode("utf-8")


def generate_key(length: int) -> bytes:
    """Create a cryptographically secure random key with exact length."""
    return secrets.token_bytes(length)


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """XOR data with key (both must have same length)."""
    return bytes(d ^ k for d, k in zip(data, key))


def encrypt_message(plaintext: str) -> Tuple[str, str]:
    """Encrypt text using OTP and return base64(ciphertext), base64(key)."""
    plaintext_bytes = text_to_bytes(plaintext)
    key = generate_key(len(plaintext_bytes))
    ciphertext = xor_bytes(plaintext_bytes, key)

    cipher_b64 = base64.b64encode(ciphertext).decode("ascii")
    key_b64 = base64.b64encode(key).decode("ascii")
    return cipher_b64, key_b64


def decrypt_message(cipher_b64: str, key_b64: str) -> str:
    """Decrypt base64 ciphertext with base64 key and return plain text."""
    ciphertext = base64.b64decode(cipher_b64)
    key = base64.b64decode(key_b64)

    if len(ciphertext) != len(key):
        raise ValueError("Ciphertext and key must be the same byte length.")

    plaintext_bytes = xor_bytes(ciphertext, key)
    return bytes_to_text(plaintext_bytes)


def render_encrypt_tab() -> None:
    st.subheader("Encrypt")
    st.write("Enter a message. A fresh random one-time key is generated for this message.")

    plaintext = st.text_area("Plaintext", placeholder="Type your secret message here...")

    if st.button("Encrypt message", type="primary"):
        if not plaintext:
            st.warning("Please enter plaintext first.")
            return

        cipher_b64, key_b64 = encrypt_message(plaintext)
        st.success("Encryption complete.")
        st.code(cipher_b64, language=None)
        st.caption("Ciphertext (Base64)")
        st.code(key_b64, language=None)
        st.caption("One-Time Key (Base64) - keep this secret and never reuse it.")


def render_decrypt_tab() -> None:
    st.subheader("Decrypt")
    st.write("Paste the Base64 ciphertext and Base64 key to recover the original message.")

    cipher_b64 = st.text_area("Ciphertext (Base64)", key="ciphertext_input")
    key_b64 = st.text_area("Key (Base64)", key="key_input")

    if st.button("Decrypt message"):
        if not cipher_b64 or not key_b64:
            st.warning("Please provide both ciphertext and key.")
            return

        try:
            plaintext = decrypt_message(cipher_b64.strip(), key_b64.strip())
            st.success("Decryption complete.")
            st.text_area("Recovered Plaintext", value=plaintext, height=140)
        except Exception as exc:
            st.error(f"Decryption failed: {exc}")


def render_info_tab() -> None:
    st.subheader("How This Works")
    st.markdown(
        """
        A One-Time Pad is theoretically unbreakable when all conditions are met:
        - The key is truly random.
        - The key is at least as long as the message.
        - The key is used only once.
        - The key is kept secret.

        This demo uses Python's `secrets` module for cryptographically secure random keys
        and stores ciphertext/key in Base64 for easy copy/paste.
        """
    )
    st.info("Never reuse a key for two different messages.")


def main() -> None:
    st.title("🔐 One-Time Pad System")
    st.write(
        "Built with Python + Streamlit. Encrypt and decrypt messages using "
        "a true one-time random key."
    )

    # Keep encrypt/decrypt side-by-side on larger screens and stacked on mobile.
    st.markdown(
        """
        <style>
        @media (max-width: 768px) {
            [data-testid="stHorizontalBlock"] {
                flex-direction: column;
            }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )

    col_encrypt, col_decrypt = st.columns(2, gap="large")
    with col_encrypt:
        render_encrypt_tab()
    with col_decrypt:
        render_decrypt_tab()

    st.divider()
    render_info_tab()


if __name__ == "__main__":
    main()
