# -*- coding: utf-8 -*-
"""
crypto_utils.py
================
Funções utilitárias de criptografia usadas no sistema de comunicação segura.

Cada função encapsula um dos pilares de segurança exigidos no trabalho:

    * Hash (SHA-256) ............ verificação de INTEGRIDADE
    * Criptografia Simétrica .... AES-256-CBC (CONFIDENCIALIDADE da mensagem)
    * Criptografia Assimétrica .. RSA-2048 (troca segura da chave simétrica)
    * Assinatura Digital ........ RSA-PSS sobre o hash (AUTENTICIDADE)

A biblioteca utilizada é a "cryptography" (https://cryptography.io).
"""

import base64

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os


# ---------------------------------------------------------------------------
# Codificação auxiliar (bytes <-> texto base64) para guardar tudo em JSON
# ---------------------------------------------------------------------------
def b64encode(dados: bytes) -> str:
    """Converte bytes em uma string base64 (para serializar em JSON)."""
    return base64.b64encode(dados).decode("utf-8")


def b64decode(texto: str) -> bytes:
    """Converte uma string base64 de volta para bytes."""
    return base64.b64decode(texto.encode("utf-8"))


# ---------------------------------------------------------------------------
# 1) HASH (SHA-256) — garante a INTEGRIDADE da mensagem
# ---------------------------------------------------------------------------
def gerar_hash(dados: bytes) -> str:
    """Calcula o hash SHA-256 dos dados e devolve em hexadecimal."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(dados)
    return digest.finalize().hex()


# ---------------------------------------------------------------------------
# 2) CRIPTOGRAFIA ASSIMÉTRICA (RSA) — par de chaves
# ---------------------------------------------------------------------------
def gerar_par_de_chaves_rsa():
    """Gera um par de chaves RSA de 2048 bits (privada, pública)."""
    chave_privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    chave_publica = chave_privada.public_key()
    return chave_privada, chave_publica


def exportar_chave_publica_pem(chave_publica) -> str:
    """Serializa uma chave pública RSA no formato PEM (texto)."""
    return chave_publica.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def importar_chave_publica_pem(pem: str):
    """Reconstrói uma chave pública RSA a partir do texto PEM."""
    return serialization.load_pem_public_key(pem.encode("utf-8"))


# ---------------------------------------------------------------------------
# 3) CRIPTOGRAFIA SIMÉTRICA (AES-256-CBC) — protege o conteúdo da mensagem
# ---------------------------------------------------------------------------
def gerar_chave_aes() -> bytes:
    """Gera uma chave AES de 256 bits (32 bytes) aleatória."""
    return os.urandom(32)


def cifrar_aes(chave: bytes, texto_claro: bytes):
    """
    Cifra os dados com AES-256 no modo CBC.
    Retorna (texto_cifrado, iv). O IV é aleatório e necessário para decifrar.
    """
    iv = os.urandom(16)  # vetor de inicialização (16 bytes para AES)

    # Aplica padding PKCS7 para o tamanho do bloco (128 bits)
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    dados_com_padding = padder.update(texto_claro) + padder.finalize()

    cifrador = Cipher(algorithms.AES(chave), modes.CBC(iv)).encryptor()
    texto_cifrado = cifrador.update(dados_com_padding) + cifrador.finalize()
    return texto_cifrado, iv


def decifrar_aes(chave: bytes, texto_cifrado: bytes, iv: bytes) -> bytes:
    """Decifra dados cifrados com AES-256-CBC e remove o padding."""
    decifrador = Cipher(algorithms.AES(chave), modes.CBC(iv)).decryptor()
    dados_com_padding = decifrador.update(texto_cifrado) + decifrador.finalize()

    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    return unpadder.update(dados_com_padding) + unpadder.finalize()


# ---------------------------------------------------------------------------
# 4) TROCA DA CHAVE SIMÉTRICA via RSA (criptografia assimétrica)
# ---------------------------------------------------------------------------
def cifrar_chave_rsa(chave_publica_destinatario, chave_aes: bytes) -> bytes:
    """Cifra a chave AES com a chave PÚBLICA do destinatário (RSA-OAEP)."""
    return chave_publica_destinatario.encrypt(
        chave_aes,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def decifrar_chave_rsa(chave_privada_destinatario, chave_aes_cifrada: bytes) -> bytes:
    """Decifra a chave AES com a chave PRIVADA do destinatário (RSA-OAEP)."""
    return chave_privada_destinatario.decrypt(
        chave_aes_cifrada,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


# ---------------------------------------------------------------------------
# 5) ASSINATURA DIGITAL (RSA-PSS) — autentica o remetente
# ---------------------------------------------------------------------------
def assinar(chave_privada_remetente, dados: bytes) -> bytes:
    """Assina os dados com a chave PRIVADA do remetente (RSA-PSS + SHA-256)."""
    return chave_privada_remetente.sign(
        dados,
        asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def verificar_assinatura(chave_publica_remetente, assinatura: bytes, dados: bytes) -> bool:
    """
    Verifica a assinatura usando a chave PÚBLICA do remetente.
    Retorna True se válida, False caso contrário (não lança exceção).
    """
    from cryptography.exceptions import InvalidSignature

    try:
        chave_publica_remetente.verify(
            assinatura,
            dados,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False
