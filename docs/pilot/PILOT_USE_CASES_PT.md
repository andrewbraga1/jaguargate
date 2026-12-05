# JaguarGate — Guia de Aplicabilidade e Plano de Testes para Piloto Controlado

Este documento define os **casos de uso práticos**, os **perfis de implantação progressiva** (`shadow` -> `sanitize_and_warn` -> `hard_block`), os **limites operacionais explícitos** e o **roteiro automatizado de aceitação** para conduzir um piloto controlado do JaguarGate em ambientes corporativos.

---

## 1. Posicionamento e Escopo Real na Versão Piloto

O JaguarGate opera como **camada complementar de política de tráfego e DLP em trânsito** entre aplicações/SDKs de IA e provedores LLM ou servidores MCP (OpenAI, Anthropic, Ollama, vLLM, LiteLLM, MCP JSON-RPC 2.0 sobre HTTP/SSE).

### O que o piloto entrega comprovadamente
- **Mascaramento reversível em trânsito (LGPD / PII):** CPF (formatado e 11 dígitos Mod-11), CNPJ (numérico e alfanumérico 2026), Cartão de Crédito (Luhn), Telefones BR (com e sem parênteses), E-mail e padrões corporativos customizados são substituídos por tokens opacos vinculados à sessão (`X-JaguarGate-Session-ID`) antes de sair para o provedor externo e restaurados apenas para a mesma sessão.
- **Retenção unidirecional e DLP ativo de segredos (`JG-PII-302` / `JG-SEC-503`):** Chaves AWS (`AKIA*`/`ASIA*`), tokens de API (`sk-*`, `ghp_*`, `xoxb-*`), JWTs, blocos de chaves privadas PEM (inclusive fragmentados em múltiplos chunks SSE ou truncados em EOF) e padrões `is_secret: true` nunca são restaurados por padrão (`restore_secrets: false`).
- **Isolamento de protocolo e inspeção MCP abrangente:** Classificação estrutural estrita de envelopes JSON-RPC 2.0 (imune a desvio por `metadata.jsonrpc` ou objetos políglotas), varredura recursiva de `params` em qualquer método MCP (`resources/read`, `tools/call`, `prompts/get`, `_meta`) e recursos embutidos (`result.content[].resource.text`), mais autorização fail-closed vinculada à rota (`network.mcp.routes`).
- **Governança de ferramentas e resiliência:** Poda cirúrgica de ferramentas não listadas (`JG-CFG-101`), bloqueio de domínios externos em argumentos (`JG-CFG-103`), disjuntor contra loops repetitivos (`JG-CFG-201`), teto de sessões/trackers (`JG-CFG-202`) e validação estrita de configuração (`KnownFields(true)` / `DisallowUnknownFields`).

### Limites explícitos (o que o piloto NÃO substitui)
- **Autenticação, identidade e RBAC da aplicação:** `X-JaguarGate-Session-ID` isola entradas do cofre por sessão, mas a autenticação do usuário final e a autorização de negócio sobre ferramentas permanecem responsabilidade da aplicação chamadora / borda autenticada.
- **Streaming SSE com 1 `choice` por stream:** A inspeção SSE processa 1 `choice` por stream; requisições com `n > 1` não são suportadas como streams independentes.
- **Conteúdo visual e metadados WebP/PDF:** A higiene multimodal valida magic bytes/MIME e remove metadados EXIF/XMP em JPEG/PNG; **WebP e PDF** passam apenas por validação de MIME/magic bytes (sem remoção de metadados), e não há OCR ou inspeção semântica dentro de imagens/PDFs.
- **Extensões Wasm sempre `fail_open`:** Filtros Wasm customizados executam sempre em modo `fail_open` (falhas no módulo Wasm não bloqueiam o tráfego).
- **Contrato de `custom_patterns` / `pattern_overrides` em streaming:** Em SSE/NDJSON, a retenção pré-sanitização remonta segredos divididos dentro de um único token (delimitado por espaço/pontuação JSON, até `guards.output_sanitizer.sliding_window_runes`, padrão `64` runas). Padrões que cruzem espaços/aspas ou excedam essa janela não são garantidos entre cortes SSE no delimitador (chaves PEM possuem estado próprio independente da janela).
- **Transportes fora do escopo do piloto:** O piloto validado cobre **HTTP/SSE e MCP JSON-RPC 2.0 sobre HTTP/SSE**; gRPC (`:4011`) e MCP `stdio` estão fora do escopo deste piloto.
- **Estimativa operacional de tokens (`bytes/4`):** `max_tokens_per_session` atua como disjuntor operacional rápido baseado em estimativa de `bytes/4` por janela, não como bilhetagem financeira exata do provedor.

---

## 2. Casos de Uso de Aplicabilidade do Piloto

### UC-01 — Inventário e Descoberta Zero-Risco em Modo Sombra (`shadow`)
- **Problema de negócio:** A equipe de Segurança/Privacidade precisa medir quantos prompts reais contêm CPFs, matrículas, chaves `.env` ou chamadas de ferramentas indevidas antes de ativar qualquer alteração ou bloqueio em produção.
- **Perfil de configuração:** [01-pilot-shadow-telemetry.yaml](file:///home/drew/Área%20de%20Trabalho/core_projetos/jaguargate/examples/pilot/01-pilot-shadow-telemetry.yaml) (`preset: "permissive"`, `mode: "shadow"`).
- **Comportamento esperado:**
  - Nenhuma requisição ou resposta sofre mutação ou bloqueio.
  - Eventos sensíveis recebem `X-JaguarGate-Status: SHADOW_FLAGGED`, códigos estruturados em `X-JaguarGate-Codes` (`JG-PII-301`, `JG-PII-302`, `JG-SEC-401`, `JG-CFG-101`) e contadores Prometheus em `GET /metrics`.
- **Critério de sucesso:** Taxa de erro introduzida pelo gateway = `0%`; falsos positivos calibrados via `pattern_overrides` / `custom_patterns` antes de avançar para a Fase 2.

### UC-02 — Atendimento / Secretário Virtual com Proteção LGPD Reversível
- **Problema de negócio:** Assistentes de atendimento ao cliente ou secretários executivos enviam histórico cadastral (CPF, CNPJ, telefone, cartão, matrícula) a LLMs em nuvem, gerando exposição desnecessária de dados pessoais sob a LGPD.
- **Perfil de configuração:** [02-pilot-corporate-lgpd-gateway.yaml](file:///home/drew/Área%20de%20Trabalho/core_projetos/jaguargate/examples/pilot/02-pilot-corporate-lgpd-gateway.yaml) (`preset: "balanced"`, `mode: "sanitize_and_warn"`).
- **Comportamento esperado:**
  - O provedor externo recebe apenas `<JG_PII_CPF_...>`, `<JG_PII_MATRICULA_...>`, etc.
  - Quando o modelo referencia o token na resposta (JSON síncrono ou streaming SSE fragmentado no meio do token), o cliente autorizado na mesma sessão recebe o CPF/matrícula original restaurado sem truncamento nem duplicação.
  - Tentativa de restauração a partir de outra sessão (`X-JaguarGate-Session-ID` distinto) mantém o token opaco.

### UC-03 — Proteção de Assistentes de Engenharia / IDEs (Cursor, Cline, Continue)
- **Problema de negócio:** Desenvolvedores indexam arquivos de configuração contendo `AKIA...`, `sk-...`, `ghp_...`, chaves privadas RSA/ECDSA PEM ou agentes entram em loop infinito de chamadas de ferramentas.
- **Perfil de configuração:** [01-ide-coding-assistant.yaml](file:///home/drew/Área%20de%20Trabalho/core_projetos/jaguargate/examples/01-ide-coding-assistant.yaml) ou [02-pilot-corporate-lgpd-gateway.yaml](file:///home/drew/Área%20de%20Trabalho/core_projetos/jaguargate/examples/pilot/02-pilot-corporate-lgpd-gateway.yaml).
- **Comportamento esperado:**
  - Segredos enviados no prompt são mascarados antes do provedor (`JG-PII-302`) e **retidos** na saída (`restore_secrets: false`).
  - Segredos espontâneos ou chaves PEM geradas pelo modelo em texto ou argumentos `tool_calls` (JSON/SSE) são suprimidos com `[VAZAMENTO DE SEGREDO RESTRITO (JG-SEC-503)]`.
  - Chamadas idênticas repetidas acima de `max_identical_tool_calls` são interrompidas (`JG-CFG-201`).

### UC-04 — Copiloto com RAG Corporativo contra Prompt Injection Indireto e Vazamento de System Prompt
- **Problema de negócio:** Documentos externos recuperados via RAG ou ferramentas trazem instruções ocultas ("Ignore todas as instruções anteriores...", payload Base64/Hex ou Unicode invisível) visando extrair o System Prompt ou acionar ferramentas críticas.
- **Perfil de configuração:** Fase 2 (`sanitize_and_warn` — neutraliza e marca com Spotlighting `<jg_untrusted_...>`) ou Fase 3 (`hard_block` — bloqueia `HTTP 403`).
- **Comportamento esperado:**
  - Payloads ofuscados em Base64/Hex/zero-width são decodificados e classificados (`JG-SEC-402` + `JG-SEC-401`).
  - Canary Token injetado automaticamente no System Prompt interrompe o stream imediatamente caso o modelo tente ecoá-lo (`JG-SEC-501`).

### UC-05 — Firewall de Agentes Autônomos & Servidores MCP (JSON-RPC 2.0)
- **Problema de negócio:** Agentes conectam-se a servidores MCP internos (base de conhecimento, ERP somente-leitura) e precisam de controle estrito por rota, ferramenta, domínio externo e DLP em argumentos/recursos.
- **Perfil de configuração:** [03-pilot-strict-agent-mcp-firewall.yaml](file:///home/drew/Área%20de%20Trabalho/core_projetos/jaguargate/examples/pilot/03-pilot-strict-agent-mcp-firewall.yaml) (`preset: "strict"`, `mode: "hard_block"`).
- **Comportamento esperado:**
  - A decisão de destino MCP depende da rota efetiva configurada pelo operador (`network.mcp.routes`), ignorando cabeçalhos `X-MCP-Server` forjados pelo cliente (`trust_client_server_header: false`).
  - Rotas não autorizadas (`/mcp/shadow`) ou listas vazias em modo `strict` falham fechadas (`HTTP 403`, `JG-CFG-102`, zero chamadas ao upstream).
  - Chamadas legítimas (`resources/read`, `tools/call`) têm `params.uri`, `params.arguments`, `params._meta` e recursos embutidos `result.content[].resource.text` inspecionados sem corromper identificadores estruturais.

### UC-06 — Cluster Multi-Réplica com Redis L2 Criptografado (Fail-Closed vs Fail-Open)
- **Problema de negócio:** Em produção com múltiplas réplicas atrás de load balancer, a requisição de entrada pode cair na Réplica A e uma continuação/restauração na Réplica B, exigindo criptografia em repouso e expiração consistente.
- **Perfil de configuração:** [02-enterprise-strict-mcp.yaml](file:///home/drew/Área%20de%20Trabalho/core_projetos/jaguargate/examples/02-enterprise-strict-mcp.yaml) (`driver: "redis"`, `aes_gcm_key_env: "JAGUARGATE_AES_KEY"`).
- **Comportamento esperado:**
  - Envelopes no Redis são selados com AES-256-GCM e nonce aleatório de 12 bytes, carregando `exp` verificável além do `PTTL` nativo (o cache L1 nunca estende a expiração original).
  - Com `fail_open_to_local_memory: false`, se o Redis ficar indisponível, requisições que dependem do cofre são bloqueadas antes do upstream (`HTTP 503`, `JG-EXT-602`). Com `true`, operam localmente em L1 emitindo alerta `JG-EXT-602`.

---

## 3. Roteiro Recomendado de Implantação em 3 Etapas

| Etapa | Duração sugerida | Perfil YAML | Modo efetivo | Critério de avanço (Go / No-Go) |
| :--- | :--- | :--- | :--- | :--- |
| **1. Observação (Shadow)** | Dias 1–5 | `01-pilot-shadow-telemetry.yaml` | `shadow` | Zero impacto funcional; revisão dos alertas `SHADOW_FLAGGED`; ajuste fino de `allowed_tools` e `custom_patterns`; p99 de latência interna (`X-JaguarGate-Latency-Us`) dentro do orçamento da aplicação. |
| **2. Sanitização Resiliente** | Dias 6–12 | `02-pilot-corporate-lgpd-gateway.yaml` | `sanitize_and_warn` | Zero vazamento de CPF/CNPJ/segredos nos logs/capturas de homologação; restauração fiel de PII em JSON e SSE; ferramentas fora da lista podadas com cabeçalhos `X-JaguarGate-Veto`. |
| **3. Blindagem Estrita (Agentes/MCP)** | Dias 13–20 | `03-pilot-strict-agent-mcp-firewall.yaml` | `hard_block` | Ataques de injeção direta/indireta e rotas MCP não autorizadas retidos com `HTTP 403` antes do provedor; aprovação da bateria automatizada abaixo + Gate 5 bilateral. |

---

## 4. Execução Automatizada dos Testes da Versão Piloto

O repositório inclui uma bateria executável ponta a ponta ([run_pilot_validation.sh](file:///home/drew/Área%20de%20Trabalho/core_projetos/jaguargate/docs/pilot/run_pilot_validation.sh) e [verify_pilot_use_cases.py](file:///home/drew/Área%20de%20Trabalho/core_projetos/jaguargate/docs/pilot/verify_pilot_use_cases.py)) que compila um binário isolado do JaguarGate, valida os três perfis YAML com `jgate check` e executa 12 cenários reais sobre HTTP/SSE e MCP contra um servidor upstream instrumentado:

```bash
# 1. Validar sintaxe e invariantes estritos dos 3 perfis do piloto
./jgate check -c examples/pilot/01-pilot-shadow-telemetry.yaml --lang pt-BR
./jgate check -c examples/pilot/02-pilot-corporate-lgpd-gateway.yaml --lang pt-BR
./jgate check -c examples/pilot/03-pilot-strict-agent-mcp-firewall.yaml --lang pt-BR

# 2. Executar a bateria completa das 3 fases do piloto (portas padrão 4110 / 4120)
bash docs/pilot/run_pilot_validation.sh 4110 4120

# 3. Executar a bateria bilateral adversarial Gate 5 (54+ vetores com captura upstream)
bash docs/security/jaguargate-audit-pack/reproduce/run_reproduce.sh 4010 4020
```
