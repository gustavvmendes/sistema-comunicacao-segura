# -*- coding: utf-8 -*-
"""
autoridade_certificadora.py
===========================
Simula uma Autoridade Certificadora (AC / CA) e o CERTIFICADO DIGITAL.

O certificado digital confirma a identidade do remetente: ele associa um
NOME (ex.: "Alice") à sua CHAVE PÚBLICA. Para que essa associação seja
confiável, a Autoridade Certificadora ASSINA o certificado com a sua própria
chave privada.

Quem confia na AC (e conhece a chave pública dela) pode então verificar que
um certificado é autêntico e não foi adulterado.

O certificado é representado como um dicionário/JSON, conforme sugerido no
enunciado do trabalho.
"""

import json

import crypto_utils as cu


class AutoridadeCertificadora:
    """Autoridade Certificadora confiável que emite e valida certificados."""

    def __init__(self, nome: str = "AC-Demo (Autoridade Certificadora Confiável)"):
        self.nome = nome
        # A AC tem seu próprio par de chaves RSA. A chave pública é distribuída
        # a todos que precisam validar certificados (no nosso caso, o Bob).
        self.chave_privada, self.chave_publica = cu.gerar_par_de_chaves_rsa()

    # ------------------------------------------------------------------
    # Conteúdo "assinável" do certificado (campos que a AC garante)
    # ------------------------------------------------------------------
    @staticmethod
    def _conteudo_para_assinar(certificado: dict) -> bytes:
        """
        Monta, de forma determinística, os bytes que são assinados pela AC.
        Inclui todos os campos do certificado, EXCETO a própria assinatura.
        """
        dados = {
            "titular": certificado["titular"],
            "chave_publica": certificado["chave_publica"],
            "emissor": certificado["emissor"],
            "valido_ate": certificado["valido_ate"],
        }
        # sort_keys garante a mesma ordem ao emitir e ao validar
        return json.dumps(dados, sort_keys=True).encode("utf-8")

    # ------------------------------------------------------------------
    # Emissão do certificado
    # ------------------------------------------------------------------
    def emitir_certificado(self, titular: str, chave_publica_titular,
                           valido_ate: str = "2030-12-31") -> dict:
        """
        Emite um certificado digital para 'titular', vinculando seu nome à
        sua chave pública e assinando tudo com a chave privada da AC.
        """
        certificado = {
            "titular": titular,
            "chave_publica": cu.exportar_chave_publica_pem(chave_publica_titular),
            "emissor": self.nome,
            "valido_ate": valido_ate,
        }

        # A AC assina o conteúdo do certificado com sua chave privada.
        assinatura = cu.assinar(self.chave_privada, self._conteudo_para_assinar(certificado))
        certificado["assinatura_ac"] = cu.b64encode(assinatura)

        return certificado

    # ------------------------------------------------------------------
    # Validação do certificado (feita por quem confia na AC)
    # ------------------------------------------------------------------
    def validar_certificado(self, certificado: dict) -> bool:
        """
        Verifica se o certificado foi realmente emitido por esta AC e não
        foi adulterado. Retorna True se válido.
        """
        try:
            assinatura = cu.b64decode(certificado["assinatura_ac"])
        except (KeyError, ValueError):
            return False

        return cu.verificar_assinatura(
            self.chave_publica,
            assinatura,
            self._conteudo_para_assinar(certificado),
        )
