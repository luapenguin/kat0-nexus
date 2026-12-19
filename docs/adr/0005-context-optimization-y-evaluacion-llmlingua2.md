# ADR-0005: Context Optimization Engine, telemetría desagregada y evaluación local de LLMLingua-2 (Go/No-Go #5)

- **Estado:** Aceptada
- **Fecha:** 2026-12-10
- **Etapa:** Etapa 5 — PoC Riesgo 5 (*Context Optimization Engine y validación local de LLMLingua-2*)

## Contexto

`kat0-nexus` transfiere contexto entre runtimes heterogéneos (`codex app-server`, `agy acp`, futuros runtimes ACP) dentro de una única sesión lógica en Zed. El riesgo 5 del plan de trabajo consiste en validar si la optimización de contexto —y en particular la compresión local basada en `LLMLingua-2` (`microsoft/llmlingua-2-bert-base-multilingual-cased-meetingbank`)— produce ahorro real medible frente a un *baseline* sin optimización, sin degradar instrucciones críticas, código, diffs Git ni errores del compilador, y sin comprometer la portabilidad de un binario Rust nativo autocontenido ni las restricciones de seguridad (`#![forbid(unsafe_code)]`, `deny.toml` con `all-features = true`, cero APIs generativas remotas).

## Decisión

1. **Telemetría desagregada sin doble conteo (`token_metrics` v3):**
   - Extender `crates/core` (`TokenSavingsBreakdown`, `TokenMetricRecord`, `HandoffPackage`) y migrar SQLite al esquema **v3** (`MIGRATION_V3`) registrando de forma separada e inconfundible:
     - Métricas estimadas del handoff (`estimated_original_bytes`, `estimated_final_bytes`, `estimated_original_tokens`, `estimated_final_tokens`, `compression_ms`, `peak_rss_kb`, `used_fallback`, `compressor_backend`).
     - Atribución disjunta de ahorro (`checkpoint_saved_tokens`, `dedup_saved_tokens`, `fts5_and_ref_saved_tokens`, `mcp_progressive_saved_tokens`, `compression_saved_tokens`) acotada estrictamente a `baseline_full_history_tokens` para impedir doble conteo.
     - Uso real reportado por cada runtime (`real_input_tokens`, `real_output_tokens`) separado de las estimaciones locales y nunca confundido con cuotas de suscripción.
   - Ejecutar `HandoffBuilder::build` y la compresión dentro de `tokio::task::spawn_blocking` en `kat0-nexus-acp` para no bloquear el reactor Tokio.

2. **Pipeline local LLMLingua-2 de 512 tokens con blindaje verbatim y fallback automático (`kat0-nexus-context`):**
   - Implementar `VerbatimShield` (protege bloques de código con *fences*, diffs unificados, errores `error[E...]`, código inline y comandos CLI exactos mediante sentinels verificados en la restauración; cualquier pérdida dispara fallback automático a `uncompressed`).
   - Implementar `Chunker512` (`MAX_MODEL_WINDOW_TOKENS = 512`, `MAX_CONTENT_TOKENS = 510` reservando `[CLS]`/`[SEP]`).
   - Implementar el *trait* `TokenClassifier` con `Llmlingua2Compressor<C>` y `LexicalTokenClassifier` (clasificador local multilingüe ES/EN + anclas técnicas, cero red, cero `unsafe`, cero descarga de pesos).
   - Incorporar `ModelArtifactSpec` (`LLMLINGUA2_MULTILINGUAL_SPEC`) con verificación SHA-256 mediante `sha2` para futuros pesos locales.
   - Aislar el adaptador de proceso auxiliar local `ReferenceProcessCompressor` tras el *feature flag* opcional `llmlingua-reference` (`std::process::Command` con argumentos separados, timeout con terminación limpia, redacción previa con `SecretRedactor` y cero dependencias adicionales).

3. **Decisión Go/No-Go #5 para `v0.1.0` (Plan B adoptado):**
   - Mantener en `v0.1.0` la **optimización estructural** (checkpoints + `blake3` + FTS5/`payload_ref` + MCP progresivo) junto con el pipeline local puro Rust **`Llmlingua2Compressor<LexicalTokenClassifier>`** como backend por defecto. **Enmienda (`v0.1.1`):** el clasificador léxico es heurístico y no un modelo LLMLingua-2, por lo que pasa a ser opt-in (`backend = "lexical"`) y el valor por defecto es `"noop"`; el ahorro por defecto procede solo de la optimización estructural.
   - **No** integrar un runtime neuronal C++/FFI obligatorio (`ort` + pesos de ~710 MiB / ~950 MiB RAM) en el binario base de `v0.1.0`; diferir un backend neuronal nativo opcional (`ort` o `candle`/`tract`) a `v0.2+` en un crate o *feature flag* aislado con pesos cuantizados INT8 verificados por SHA-256.

## Resultados medidos (`kat0-nexus context bench --iterations 10`)

Medición reproducible sobre corpus multilingüe (español, inglés, código Rust, diff Git unificado, `error[E0382]`, logs volcados a `payload_blobs` y descubrimiento MCP progresivo; perfil `debug` en Linux x86_64):

| Estrategia | Tokens (baseline → final) | Ahorro neto | Desglose disjunto (`cp / dedup / ref / mcp / comp`) | Latencia p95 | Peak RSS | Preservación crítica | Fallbacks |
|---|---:|---:|---|---:|---:|---:|---:|
| Baseline (sin optimización) | 4 159 → 4 159 | 0.0 % | `0 / 0 / 0 / 0 / 0` | 0.80 ms | 66.1 MiB | 100.0 % | 0 |
| Estructural (checkpoints + `blake3` + FTS5/refs + MCP prog.) | 4 158 → 983 | **76.4 %** | `509 / 92 / 1600 / 1450 / 0` | 2.63 ms | 66.1 MiB | 100.0 % | 0 |
| Estructural + LLMLingua-2 local (pipeline 512 tokens) | 4 158 → 915 | **78.0 %** | `509 / 92 / 1600 / 1450 / 68` | 3.53 ms | 66.1 MiB | 100.0 % | 0 |

**Conclusión cuantitativa:**
- La mayor parte del ahorro (**76.4 %**) proviene de las capas estructurales sin pérdida (checkpoints incrementales, volcado de payloads grandes a `payload_blobs`, descubrimiento MCP progresivo y deduplicación `blake3`).
- El pipeline local de clasificación por tokens de 512 tokens añade reducción adicional sobre prosa redundante (**78.0 %** total) con **+0.90 ms p95**, **0 MiB de RAM extra**, **0 MiB de pesos en disco**, **0 fallbacks** y **100.0 %** de preservación verbatim de directivas críticas, código, diffs y errores.

## Evaluación de backends nativos Rust (`ort` vs `candle` vs `tract`) y cadena de suministro

| Candidato | Madurez BERT/XLM-RoBERTa token classification | Licencia | Impacto en `deny.toml` / `#![forbid(unsafe_code)]` / portabilidad | Veredicto |
|---|---|---|---|---|
| `ort` (`2.0.0-rc.12`) + `tokenizers` (`0.22.2`) | Alta (`Session::builder`, `commit_from_file`, `TensorRef::from_array_view`, `extract_tensor`; verificado con Context7 `/websites/rs_ort_ort` y `/huggingface/tokenizers`) | `MIT OR Apache-2.0` (`tokenizers`: `Apache-2.0`) | Requiere biblioteca nativa C++ `libonnxruntime` (FFI/descarga binaria en `build.rs` o runtime) y pesos ONNX (~710 MiB FP32 / ~180 MiB INT8, ~950 MiB RSS). Incompatible como dependencia por defecto con `all-features = true` en `deny.toml` multiplataforma y con un binario ligero `v0.1.0`. | **Candidato principal para `v0.2+`** tras *feature* dedicado + crate FFI aislado + pesos INT8 verificados por SHA-256. |
| `candle` (`candle-core` / `candle-transformers`) | Media-alta para BERT/XLM-R en Rust puro | `MIT OR Apache-2.0` | Evita C++ `libonnxruntime`, pero incrementa sustancialmente el árbol de dependencias, tiempo de compilación y sigue requiriendo ~710 MiB de pesos y alta RAM en CPU para BERT multilingüe. | Alternativa Rust pura para evaluar en `v0.2+` junto a `ort`. |
| `tract` (`tract-onnx`) | Media (requiere validar operadores dinámicos de XLM-R/BERT exportados a ONNX) | `MIT OR Apache-2.0` | Rust puro sin C++, pero menor aceleración SIMD/INT8 que ONNX Runtime en CPU para secuencias de 512 tokens. | Candidato secundario para `v0.2+`. |
| **Modelo upstream evaluado:** `microsoft/llmlingua-2-bert-base-multilingual-cased-meetingbank` | 512 tokens (`[CLS]`/`[SEP]` + 510 contenido), multilingüe (ES/EN) | `MIT` (compatible con `Apache-2.0`) | ~710 MiB en disco (FP32) / ~950 MiB RSS; no se redistribuye dentro del repositorio ni del binario `v0.1.0`. Se audita mediante `ModelArtifactSpec::verify_sha256_bytes`. | Compatible en licencia; evaluable opcionalmente vía `--features llmlingua-reference` o futuro backend `ort` en `v0.2+`. |

## Consecuencias

- **Positivas:**
  - `kat0-nexus` mantiene un único binario Rust nativo sin Node.js, Python ni descargas obligatorias de modelos en `v0.1.0`.
  - `cargo deny --locked check` (`all-features = true` sobre 5 targets) y `#![forbid(unsafe_code)]` permanecen 100 % en verde.
  - Los usuarios pueden inspeccionar telemetría real vs estimada por sesión (`kat0-nexus session show <id>`) y reproducir el benchmark en cualquier máquina (`kat0-nexus context bench [--iterations N] [--json]`).
  - La frontera `TokenClassifier` permite incorporar `ort` o `candle` en `v0.2+` sin refactorizar `HandoffBuilder`, `Chunker512`, `VerbatimShield` ni `token_metrics`.
- **Compromisos:**
  - En `v0.1.0`, la compresión semántica neuronal con pesos BERT/XLM-RoBERTa queda opt-in (vía proceso local auxiliar `llmlingua-reference`), confiando el ahorro principal al motor estructural + clasificador léxico local.
