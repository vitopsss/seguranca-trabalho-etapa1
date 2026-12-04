# Relatório de Validação Cruzada (Etapa 2)

**Disciplina:** Segurança da Informação, IFAM, turma V
**Grupo avaliador (Grupo 2):** João Victor Passos Lima, Luiz André, Antônio Lúcio
**Grupo avaliado (Grupo 12):** Davi Camargo e Ester Lohana
**Repositório avaliado:** https://github.com/davi-cam/seguranca-criptografica
**Issue aberta no repositório avaliado:** https://github.com/davi-cam/seguranca-criptografica/issues/1
**Versão testada:** tag `v1.0-entrega`, commit `1c3c5ec`
**Ferramenta avaliada:** `cryptosafe.py` (CrypSafe)
**Data dos testes:** 02/12/2026
**Ambiente:** Windows 11 Pro, Python 3.13.7, `cryptography` 48.0.0 (a versão fixada no `requirements.txt` deles), venv novo criado a partir do README. Para conferir os resultados usamos referências independentes: `Get-FileHash`, `hashlib`, a biblioteca `cryptography` chamada direto e o OpenSSL.

## 1. Resultado geral

Os 8 testes foram aprovados. A ferramenta instalou como o README descreve, calculou o SHA-256 corretamente, gerou chaves Ed25519 nos formatos PEM combinados na Etapa 1, assinou e verificou, e rejeitou arquivo alterado e chave errada. Na interoperabilidade (T08), ela verificou com sucesso uma assinatura produzida pela nossa ferramenta.

Estados: **AP** = aprovado, **RE** = reprovado, **BL** = bloqueado.

| Teste | Descrição | Esperado | Observado | Estado | Evidência |
|---|---|---|---|---|---|
| T01 | Instalar e executar conforme o README | Instalação sem passos extras e ajuda funcionando | `python -m venv` e `pip install -r requirements.txt` sem erro. `--help` sai com código 0 e lista os 5 comandos. Nenhum passo fora do README. | AP | `evidencias/execucao_grupo12.log`, seção T01 |
| T02 | SHA-256 contra referência independente | Hash igual ao de referência | `abc` dá `ba7816bf…15ad`, igual ao vetor do NIST, ao `Get-FileHash` e ao `hashlib`. `exemplos/declaracao.txt` dá `88713fe4…9cff` nas três fontes. `check` com o hash correto sai com 0. | AP | log, seção T02 |
| T03 | Alterar arquivo e comparar hash | Hash muda e `check` recusa | Com um byte a mais o hash passa a `afa5d8cb…f644`. `check` contra o hash original responde "O hash diverge da referência." (código 1). O arquivo original continua com código 0. | AP | log, seção T03 |
| T04 | Gerar par Ed25519 em PEM | Chave privada PKCS#8 e pública SPKI | `keygen` sai com 0. Cabeçalhos `BEGIN PRIVATE KEY` e `BEGIN PUBLIC KEY`. A `cryptography` carrega as duas como Ed25519 e confirma que formam um par. O `openssl pkey` lê as duas como ED25519. | AP | log, seção T04 |
| T05 | Assinar e verificar o original | Assinatura de 64 bytes e verificação válida | `sign` gera 64 bytes. `verify` responde "Assinatura válida." (código 0). A `cryptography` valida a mesma assinatura de forma independente. | AP | log, seção T05, `evidencias/T05_assinatura_grupo12.sig` |
| T06 | Alterar o arquivo após assinar | Verificação rejeitada | Com um byte a mais e com um byte trocado, `verify` responde "Assinatura inválida." (código 1) nos dois casos. | AP | log, seção T06 |
| T07 | Verificar com outra chave pública | Verificação rejeitada | Usando a chave pública de um segundo par, `verify` responde "Assinatura inválida." (código 1). | AP | log, seção T07 |
| T08 | Assinar com a nossa ferramenta e verificar com a avaliada | Assinatura aceita | Nossa `seguranca.py` gerou o par e uma assinatura binária de 64 bytes sobre `declaracao.txt`. A `cryptosafe.py verify`, com o mesmo arquivo e a nossa chave pública PEM, respondeu "Assinatura válida." (código 0). Como controle negativo, a mesma assinatura com a chave pública deles foi rejeitada (código 1). | AP | log, seção T08, `evidencias/T08_assinatura_grupo2.sig`, `evidencias/T08_chave_publica_grupo2.pem` |

## 2. Observações

- **Testes automatizados do grupo.** Rodamos também o `unittest` do repositório deles: 9 testes, todos passando (`evidencias/execucao_grupo12.log`, seção EXTRA). Eles usam IDs próprios (TI01 a TI06), diferentes dos T01 a T08 desta etapa, mas cobrem os mesmos comportamentos.
- **Códigos de saída.** A ferramenta devolve 0 para sucesso, 1 para falha de verificação e 2 para erro de uso, como o README afirma. Isso facilita automação.
- **README.** A demonstração do README funciona do começo ao fim. Há uma frase informal no texto ("nome qualquer q eu botei kk") que vale revisar antes de uma entrega formal.
- **Chave privada sem senha.** O `keygen` grava a chave privada sem proteção por senha. O grupo declara isso como limitação e o nosso projeto tem a mesma. Fica registrado só como ponto de atenção.

## 3. Não conformidades

Não foram observadas não conformidades nos testes executados (T01 a T08).

## 4. Limitações desta avaliação

- Testamos apenas em Windows 11 com PowerShell. As instruções de Bash (Linux e macOS) do README não foram executadas por nós.
- A interoperabilidade (T08) foi testada em um sentido: assinatura nossa verificada pela ferramenta deles. A ferramenta deles produz o mesmo formato (PEM, assinatura binária de 64 bytes), e a verificação independente com `cryptography` e OpenSSL confirma que o formato é padrão.
- Não avaliamos desempenho nem arquivos grandes.

## 5. Conclusão técnica

- **Atendimento aos requisitos:** a ferramenta do Grupo 12 atende o que a especificação da Etapa 1 pede nos pontos cobertos por T01 a T08.
- **Interoperabilidade (T08):** aprovada. Ela verificou a assinatura produzida pela nossa ferramenta.
- **Problemas e limitações:** nenhum defeito encontrado. Ficam como pontos de atenção a chave privada sem senha e a frase informal no README.
- **Classificação final: Conforme.** Todos os testes obrigatórios aplicáveis foram aprovados.

Os arquivos de evidência estão em `docs/evidencias/` deste repositório.
