# -*- coding: utf-8 -*-
"""
usuario.py
==========
Representa um usuário (Alice ou Bob) do sistema de comunicação segura.

Cada usuário possui:
    * um par de chaves RSA (privada/pública);
    * um certificado digital emitido por uma Autoridade Certificadora (AC).

Um usuário pode:
    * ENVIAR uma mensagem segura  -> monta o "pacote seguro" (montar_pacote)
    * RECEBER uma mensagem segura  -> valida e decifra o pacote (abrir_pacote)
"""

import crypto_utils as cu
from autoridade_certificadora import AutoridadeCertificadora


class Usuario:
    def __init__(self, nome: str, ac: AutoridadeCertificadora):
        self.nome = nome
        self.chave_privada, self.chave_publica = cu.gerar_par_de_chaves_rsa()
        # O usuário solicita à AC um certificado que vincula seu nome à chave pública.
        self.certificado = ac.emitir_certificado(nome, self.chave_publica)

    # ==================================================================
    # LADO DO REMETENTE (ex.: Alice enviando para Bob)
    # ==================================================================
    def montar_pacote(self, mensagem: str, chave_publica_destinatario) -> dict:
        """
        Monta um pacote seguro contendo a mensagem protegida.

        Etapas:
          1. Gera uma chave AES aleatória (chave de sessão).
          2. Cifra a mensagem com AES (confidencialidade).
          3. Calcula o hash SHA-256 da mensagem (integridade).
          4. Assina o hash com a chave privada do remetente (autenticidade).
          5. Cifra a chave AES com a chave pública do destinatário (RSA).
          6. Inclui o certificado digital do remetente.
        """
        mensagem_bytes = mensagem.encode("utf-8")

        # (1) chave simétrica de sessão
        chave_aes = cu.gerar_chave_aes()

        # (2) confidencialidade: cifra a mensagem com AES
        mensagem_cifrada, iv = cu.cifrar_aes(chave_aes, mensagem_bytes)

        # (3) integridade: hash SHA-256 da mensagem original
        hash_mensagem = cu.gerar_hash(mensagem_bytes)

        # (4) autenticidade: assina o hash com a chave privada do remetente
        assinatura = cu.assinar(self.chave_privada, bytes.fromhex(hash_mensagem))

        # (5) troca segura da chave: cifra a chave AES com a chave pública do Bob
        chave_aes_cifrada = cu.cifrar_chave_rsa(chave_publica_destinatario, chave_aes)

        # (6) monta o pacote (tudo serializável em JSON)
        pacote = {
            "remetente": self.nome,
            "certificado": self.certificado,
            "mensagem_cifrada": cu.b64encode(mensagem_cifrada),
            "iv": cu.b64encode(iv),
            "chave_aes_cifrada": cu.b64encode(chave_aes_cifrada),
            "hash_mensagem": hash_mensagem,
            "assinatura": cu.b64encode(assinatura),
        }
        return pacote

    # ==================================================================
    # LADO DO DESTINATÁRIO (ex.: Bob recebendo de Alice)
    # ==================================================================
    def abrir_pacote(self, pacote: dict, ac: AutoridadeCertificadora) -> str:
        """
        Valida e decifra um pacote seguro. Lança ValueError em qualquer
        falha de segurança (certificado inválido, assinatura inválida ou
        integridade comprometida).

        Etapas de verificação:
          1. Valida o certificado do remetente junto à AC.
          2. Extrai a chave pública do remetente a partir do certificado.
          3. Decifra a chave AES com a própria chave privada (RSA).
          4. Decifra a mensagem com AES.
          5. Verifica a INTEGRIDADE: recalcula o hash e compara.
          6. Verifica a ASSINATURA (autenticidade) com a chave pública do remetente.
        """
        # (1) Certificado: confirma a identidade do remetente
        if not ac.validar_certificado(pacote["certificado"]):
            raise ValueError("Certificado digital inválido ou adulterado! "
                             "A identidade do remetente NÃO pode ser confirmada.")

        # (2) Chave pública do remetente vem do certificado já validado
        chave_publica_remetente = cu.importar_chave_publica_pem(
            pacote["certificado"]["chave_publica"]
        )

        # (3) Decifra a chave AES de sessão com a chave privada do destinatário
        chave_aes = cu.decifrar_chave_rsa(
            self.chave_privada, cu.b64decode(pacote["chave_aes_cifrada"])
        )

        # (4) Decifra a mensagem com AES
        try:
            mensagem_bytes = cu.decifrar_aes(
                chave_aes,
                cu.b64decode(pacote["mensagem_cifrada"]),
                cu.b64decode(pacote["iv"]),
            )
        except Exception:
            raise ValueError("Falha ao decifrar a mensagem: conteúdo adulterado "
                             "ou chave incorreta.")

        # (5) Integridade: recalcula o hash e compara com o do pacote
        hash_recalculado = cu.gerar_hash(mensagem_bytes)
        if hash_recalculado != pacote["hash_mensagem"]:
            raise ValueError("Falha de INTEGRIDADE! O hash não confere: "
                             "a mensagem foi alterada.")

        # (6) Autenticidade: a assinatura deve corresponder ao hash informado
        assinatura_valida = cu.verificar_assinatura(
            chave_publica_remetente,
            cu.b64decode(pacote["assinatura"]),
            bytes.fromhex(pacote["hash_mensagem"]),
        )
        if not assinatura_valida:
            raise ValueError("Falha de AUTENTICIDADE! A assinatura digital não "
                             "corresponde ao remetente.")

        # Tudo certo: devolve a mensagem original
        return mensagem_bytes.decode("utf-8")
