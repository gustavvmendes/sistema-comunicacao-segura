# Trabalho Prático 1 — Sistema de Comunicação Segura entre Usuários

Aplicação em **Python** que simula a troca segura de mensagens entre dois
usuários (**Alice** e **Bob**), combinando os principais mecanismos de
segurança da informação.

## Objetivo

Demonstrar, na prática, como garantir **confidencialidade**, **integridade**
e **autenticidade** em uma comunicação, utilizando:

| Mecanismo | Técnica usada | Garante |
|-----------|---------------|---------|
| Hash | SHA-256 | **Integridade** — a mensagem não foi alterada |
| Criptografia Simétrica | AES-256-CBC | **Confidencialidade** — protege o conteúdo |
| Criptografia Assimétrica | RSA-2048 (OAEP) | Troca segura da chave simétrica |
| Assinatura Digital | RSA-PSS sobre o hash | **Autenticidade** do remetente |
| Certificado Digital | JSON assinado por uma AC simulada | Confirma a **identidade** do remetente |

## Fundamentação teórica

- **Hash (SHA-256):** resumo criptográfico de tamanho fixo. Qualquer alteração
  na mensagem produz um hash totalmente diferente, permitindo detectar
  adulterações.
- **Criptografia Simétrica (AES):** usa uma única chave para cifrar e decifrar.
  É rápida e ideal para o conteúdo da mensagem. Aqui usamos AES-256 no modo CBC.
- **Criptografia Assimétrica (RSA):** usa um par de chaves (pública/privada).
  Como o AES exige compartilhar a mesma chave, ela é cifrada com a **chave
  pública do destinatário** e só pode ser aberta com a **chave privada** dele.
- **Assinatura Digital:** o remetente cifra o hash da mensagem com sua **chave
  privada**. Qualquer um pode verificar com a **chave pública** do remetente,
  comprovando que a mensagem veio realmente dele e não foi alterada.
- **Certificado Digital:** documento (aqui em JSON) que vincula o nome do
  titular à sua chave pública. É assinado por uma **Autoridade Certificadora
  (AC)** confiável. Assim o destinatário tem certeza de que a chave pública
  pertence mesmo ao remetente, e não a um impostor.

## Estrutura do projeto

```
crypto_utils.py              # Funções de hash, AES, RSA e assinatura digital
autoridade_certificadora.py  # AC simulada: emite e valida certificados (JSON)
usuario.py                   # Classe Usuario: monta (envia) e abre (recebe) pacotes
main.py                      # Demonstração com 4 cenários (sucesso + ataques)
requirements.txt             # Dependências
```

## Como executar

1. Instale a dependência:

   ```bash
   pip install -r requirements.txt
   ```

2. Execute a demonstração:

   ```bash
   python main.py
   ```

## O "pacote seguro" enviado de Alice para Bob

Ao enviar, Alice monta um pacote (dicionário/JSON) com:

```jsonc
{
  "remetente": "Alice",
  "certificado": { ... },          // certificado digital assinado pela AC
  "mensagem_cifrada": "...",       // mensagem protegida com AES (base64)
  "iv": "...",                     // vetor de inicialização do AES
  "chave_aes_cifrada": "...",      // chave AES cifrada com a chave pública do Bob (RSA)
  "hash_mensagem": "...",          // SHA-256 da mensagem original (hex)
  "assinatura": "..."              // hash assinado com a chave privada da Alice
}
```

Ao receber, Bob faz **6 verificações**:

1. Valida o **certificado** de Alice junto à AC (identidade);
2. Extrai a **chave pública** de Alice do certificado;
3. Decifra a **chave AES** com sua própria chave privada (RSA);
4. Decifra a **mensagem** com AES;
5. Recalcula o **hash** e compara (integridade);
6. Verifica a **assinatura** com a chave pública de Alice (autenticidade).

Se qualquer etapa falhar, o sistema **rejeita** a mensagem.

## Resultados esperados (cenários demonstrados no `main.py`)

| Cenário | Ação | Resultado |
|---------|------|-----------|
| 1 | Envio normal, pacote íntegro | ✅ Mensagem decifrada com sucesso |
| 2 | Mensagem cifrada adulterada | ❌ Falha de **integridade** detectada |
| 3 | Assinatura digital adulterada | ❌ Falha de **autenticidade** detectada |
| 4 | Certificado digital adulterado | ❌ **Identidade** não confirmada |

Isso confirma que o sistema garante **segurança, integridade e autenticidade**:
a mensagem só é lida corretamente quando nada no pacote foi alterado.
