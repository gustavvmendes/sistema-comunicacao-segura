# -*- coding: utf-8 -*-
"""
main.py
=======
Sistema de Comunicação Segura entre Usuários (Alice e Bob)
Trabalho Prático 1 - Segurança de Software

Demonstra a troca segura de mensagens usando:
    * Hash (SHA-256) ............ integridade
    * Criptografia Simétrica .... AES-256-CBC (confidencialidade)
    * Criptografia Assimétrica .. RSA-2048 (troca da chave de sessão)
    * Assinatura Digital ........ RSA-PSS (autenticidade do remetente)
    * Certificado Digital ....... emitido por uma AC simulada (identidade)

O programa executa 4 cenários:
    1) Envio normal (tudo íntegro)            -> mensagem decifrada com sucesso
    2) Mensagem cifrada adulterada            -> falha de INTEGRIDADE
    3) Assinatura digital adulterada          -> falha de AUTENTICIDADE
    4) Certificado digital adulterado         -> identidade NÃO confirmada
"""

import copy
import json
import sys

# Garante que acentos sejam exibidos corretamente no console (Windows/Linux).
try:
    sys.stdout.reconfigure(encoding="utf-8")
except (AttributeError, ValueError):
    pass

from autoridade_certificadora import AutoridadeCertificadora
from usuario import Usuario
import crypto_utils as cu


def separador(titulo: str):
    print("\n" + "=" * 70)
    print(f"  {titulo}")
    print("=" * 70)


def main():
    # ------------------------------------------------------------------
    # Configuração inicial: AC, Alice e Bob
    # ------------------------------------------------------------------
    separador("CONFIGURAÇÃO INICIAL")
    ac = AutoridadeCertificadora()
    print(f"[AC] Autoridade Certificadora criada: {ac.nome}")

    alice = Usuario("Alice", ac)
    bob = Usuario("Bob", ac)
    print("[OK] Alice e Bob criados, cada um com par de chaves RSA e certificado digital.")

    print("\nCertificado digital da Alice (assinado pela AC):")
    print(json.dumps(alice.certificado, indent=2, ensure_ascii=False)[:600] + "\n...")

    mensagem_original = "Ola Bob! Esta e uma mensagem secreta da Alice. :)"

    # ==================================================================
    # CENÁRIO 1 — Envio normal (pacote íntegro)
    # ==================================================================
    separador("CENÁRIO 1 — ENVIO NORMAL (pacote íntegro)")
    print(f"[Alice] Mensagem original: {mensagem_original!r}")

    pacote = alice.montar_pacote(mensagem_original, bob.chave_publica)
    print("[Alice] Pacote seguro montado e 'enviado' para o Bob.")
    print(f"        - hash SHA-256 da mensagem: {pacote['hash_mensagem'][:32]}...")
    print(f"        - mensagem cifrada (AES):   {pacote['mensagem_cifrada'][:40]}...")
    print(f"        - chave AES cifrada (RSA):  {pacote['chave_aes_cifrada'][:40]}...")

    try:
        recebida = bob.abrir_pacote(pacote, ac)
        print(f"\n[Bob] Certificado VÁLIDO, integridade e assinatura OK.")
        print(f"[Bob] Mensagem decifrada: {recebida!r}")
        print("[RESULTADO] >>> SUCESSO: comunicação segura, íntegra e autêntica.")
    except ValueError as e:
        print(f"[RESULTADO] >>> ERRO inesperado: {e}")

    # ==================================================================
    # CENÁRIO 2 — Mensagem adulterada (ataque à INTEGRIDADE)
    # Situação: a golpista Mallory está no meio do caminho (Man-in-the-Middle)
    #           e quer SABOTAR a mensagem que a Alice mandou para o Bob.
    # ==================================================================
    separador("CENÁRIO 2 — MENSAGEM ADULTERADA (integridade)")
    print("Situação: Mallory (golpista) interceptou o pacote e quer estragar/")
    print("          modificar a mensagem da Alice antes de entregar ao Bob.")
    print(f"[Alice]   Enviou: {mensagem_original!r}")

    pacote_adulterado = copy.deepcopy(pacote)
    # Mallory NÃO tem a chave AES, então só consegue mexer nos bytes às cegas.
    cifrada = bytearray(cu.b64decode(pacote_adulterado["mensagem_cifrada"]))
    cifrada[0] ^= 0x01  # inverte 1 bit do byte 0 do texto cifrado
    pacote_adulterado["mensagem_cifrada"] = cu.b64encode(bytes(cifrada))
    print("[Mallory] Alterou bytes da mensagem cifrada (sem ter a chave AES).")
    print("[técnico] Inverteu 1 bit do byte 0 do texto cifrado (AES-256-CBC).")
    print(f"[técnico] Hash SHA-256 que veio no pacote: {pacote['hash_mensagem'][:24]}...")

    try:
        recebida = bob.abrir_pacote(pacote_adulterado, ac)
        print(f"[Bob]     Mensagem aceita: {recebida!r}")
        print("[RESULTADO] >>> FALHA DE SEGURANÇA: adulteração não detectada!")
    except ValueError as e:
        # Mostra, tecnicamente, o hash recalculado a partir do que o Bob decifrou
        chave_aes_t = cu.decifrar_chave_rsa(bob.chave_privada,
                                            cu.b64decode(pacote_adulterado["chave_aes_cifrada"]))
        msg_corrompida = cu.decifrar_aes(chave_aes_t,
                                         cu.b64decode(pacote_adulterado["mensagem_cifrada"]),
                                         cu.b64decode(pacote_adulterado["iv"]))
        print(f"[técnico] Hash recalculado pelo Bob:      {cu.gerar_hash(msg_corrompida)[:24]}...")
        print("[técnico] Os hashes são DIFERENTES -> integridade violada.")
        print(f"[Bob]     Detectou problema: {e}")
        print("[RESULTADO] >>> CORRETO: o hash não bate, mensagem rejeitada.")

    # ==================================================================
    # CENÁRIO 3 — Assinatura forjada (ataque à AUTENTICIDADE)
    # Situação: Mallory quer ENGANAR o Bob fingindo que a mensagem veio da
    #           Alice, mas ela NÃO tem a chave privada da Alice para assinar.
    # ==================================================================
    separador("CENÁRIO 3 — ASSINATURA FORJADA (autenticidade)")
    print("Situação: Mallory quer se passar pela Alice, mas não tem a chave")
    print("          PRIVADA dela. Ela tenta forjar/alterar a assinatura.")

    pacote_adulterado = copy.deepcopy(pacote)
    assinatura = bytearray(cu.b64decode(pacote_adulterado["assinatura"]))
    print(f"[técnico] Assinatura original (RSA-PSS), bytes iniciais: {pacote['assinatura'][:24]}...")
    assinatura[10] ^= 0xFF  # tenta "inventar" uma assinatura
    pacote_adulterado["assinatura"] = cu.b64encode(bytes(assinatura))
    print("[Mallory] Forjou uma assinatura tentando imitar a Alice.")
    print(f"[técnico] Assinatura forjada, bytes iniciais:           {pacote_adulterado['assinatura'][:24]}...")
    print("[técnico] Bob verifica a assinatura (RSA-PSS + SHA-256) com a")
    print("[técnico] CHAVE PÚBLICA da Alice extraída do certificado.")

    try:
        recebida = bob.abrir_pacote(pacote_adulterado, ac)
        print(f"[Bob]     Mensagem aceita: {recebida!r}")
        print("[RESULTADO] >>> FALHA DE SEGURANÇA: assinatura falsa aceita!")
    except ValueError as e:
        print(f"[Bob]     Detectou problema: {e}")
        print("[RESULTADO] >>> CORRETO: a verificação RSA-PSS falhou. Só a chave")
        print("            PRIVADA da Alice geraria uma assinatura válida.")

    # ==================================================================
    # CENÁRIO 4 — Certificado falso (ataque à IDENTIDADE)
    # Situação: Mallory é mais esperta. Ela monta um pacote VÁLIDO com a
    #           PRÓPRIA chave (assina com a chave dela, que combina com a
    #           chave pública dela)... mas se apresenta como "Alice".
    #           Para isso, troca o titular do certificado para "Alice".
    # ==================================================================
    separador("CENÁRIO 4 — CERTIFICADO FALSO (identidade)")
    print("Situação: Mallory monta uma mensagem 100% válida com a chave DELA,")
    print("          mas tenta se passar pela Alice trocando o nome no certificado.")

    mallory = Usuario("Mallory", ac)
    pacote_falso = mallory.montar_pacote(
        "Bob, pode transferir tudo para a minha conta! (Alice)", bob.chave_publica
    )
    # Tudo no pacote da Mallory é coerente entre si (assinatura bate com a
    # chave dela). O truque é mentir no campo 'titular' do certificado:
    print("[técnico] A AC assinou o certificado sobre os campos:")
    print("[técnico]   {titular, chave_publica, emissor, valido_ate}")
    print(f"[técnico] Titular original no certificado da Mallory: {pacote_falso['certificado']['titular']!r}")
    pacote_falso["certificado"]["titular"] = "Alice"
    print("[Mallory] Trocou o titular do próprio certificado para 'Alice'.")
    print(f"[técnico] Titular após a fraude: {pacote_falso['certificado']['titular']!r}")
    print("[técnico] Bob revalida a assinatura da AC sobre esses campos.")

    try:
        recebida = bob.abrir_pacote(pacote_falso, ac)
        print(f"[Bob]     Mensagem aceita como vinda da Alice: {recebida!r}")
        print("[RESULTADO] >>> FALHA DE SEGURANÇA: impostora aceita como Alice!")
    except ValueError as e:
        print(f"[Bob]     Detectou problema: {e}")
        print("[RESULTADO] >>> CORRETO: mudar 'titular' alterou os campos assinados,")
        print("            então a assinatura da AC não confere (ela não tem a")
        print("            chave PRIVADA da AC para reassinar o certificado falso).")

    # ==================================================================
    # CENÁRIO 5 — SABOTAGEM DIRIGIDA: trocar "R$ 0100" por "R$ 9000"
    # ------------------------------------------------------------------
    # Aqui o atacante NÃO mexe às cegas. Ele conhece o formato da mensagem
    # e usa um ataque real (bit-flipping no modo CBC) para alterar o VALOR
    # de forma controlada, sem nunca ter a chave AES.
    #
    # Objetivo do atacante: que o Bob pague R$ 9000 em vez de R$ 0100.
    # Lição: a criptografia (AES) ESCONDE, mas sozinha NÃO impede que o
    #        conteúdo seja modificado. Quem detecta a sabotagem é o
    #        HASH + ASSINATURA (integridade/autenticidade).
    # ==================================================================
    separador("CENÁRIO 5 — SABOTAGEM DIRIGIDA (R$ 0100 → R$ 9000)")

    # A frase é montada para que o valor fique no 1º bloco de 16 bytes do AES:
    #   "PAGAR 0100 reais" -> exatamente 16 caracteres
    mensagem_banco = "PAGAR 0100 reais para Bob"
    print(f"[Alice] Mensagem original: {mensagem_banco!r}")

    pacote_banco = alice.montar_pacote(mensagem_banco, bob.chave_publica)

    # --- Ataque: bit-flipping no IV do AES-CBC ---
    # No modo CBC, alterar um byte do IV altera, de forma previsível, o byte
    # correspondente do PRIMEIRO bloco decifrado (sem corromper o resto).
    # Regra: novo_IV[i] = IV[i] XOR (texto_atual[i] XOR texto_desejado[i])
    trecho_atual    = b"PAGAR 0100 reais"
    trecho_desejado = b"PAGAR 9000 reais"

    iv = bytearray(cu.b64decode(pacote_banco["iv"]))
    for i in range(len(iv)):
        iv[i] ^= trecho_atual[i] ^ trecho_desejado[i]
    pacote_banco["iv"] = cu.b64encode(bytes(iv))
    print("[Atacante] Aplicou bit-flipping no IV para trocar o valor (sem ter a chave AES).")

    # Prova de que o ataque ao CONTEÚDO funcionou: decifrando manualmente,
    # o texto realmente virou "9000". Ou seja, o AES sozinho NÃO protegeu.
    chave_aes = cu.decifrar_chave_rsa(bob.chave_privada,
                                      cu.b64decode(pacote_banco["chave_aes_cifrada"]))
    texto_forjado = cu.decifrar_aes(
        chave_aes,
        cu.b64decode(pacote_banco["mensagem_cifrada"]),
        cu.b64decode(pacote_banco["iv"]),
    ).decode("utf-8", errors="replace")
    print(f"[!] Texto que o atacante CONSEGUIU forjar (decifrado): {texto_forjado!r}")
    print("    -> A criptografia AES, sozinha, NÃO impediu a alteração do valor!")

    # Agora o Bob processa o pacote normalmente, com TODAS as verificações:
    try:
        recebida = bob.abrir_pacote(pacote_banco, ac)
        print(f"[Bob] Mensagem aceita: {recebida!r}")
        print("[RESULTADO] >>> FALHA DE SEGURANÇA: o Bob pagaria R$ 9000!")
    except ValueError as e:
        print(f"[Bob] Detectou problema: {e}")
        print("[RESULTADO] >>> CORRETO: sabotagem bloqueada — o Bob NÃO paga R$ 9000.")
        print("            O HASH + ASSINATURA denunciaram a alteração do conteúdo.")

    separador("FIM DA DEMONSTRAÇÃO")
    print("Conclusão: o sistema garante CONFIDENCIALIDADE, INTEGRIDADE e")
    print("AUTENTICIDADE. Qualquer adulteração no pacote é detectada e rejeitada.\n")


if __name__ == "__main__":
    main()
