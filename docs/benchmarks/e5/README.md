# Medición de contención de la Etapa 5

La línea base es `f3f6867` (`v0.7.0`). Las mediciones se hicieron el
2026-12-31 en Linux x86-64, con un Ryzen 9 5950X de 32 hilos, Rust 1.100.1
y SQLite incluido por `rusqlite` 0.43.0. Cada proceso usó una base SQLite
nueva en WAL sobre el `tmpfs` de `/tmp`. Los resultados caracterizan esta
carga local y no representan E/S sobre SSD ni tiempos de inferencia reales.

Cada ejecución mantiene 32 sesiones ACP en una conexión dúplex con dos
adaptadores simulados. Precarga 96 eventos por sesión y despacha 60 tandas
de 32 prompts, a una tanda por segundo. Cada tanda combina los prompts
con 32 búsquedas FTS5 y 32 consultas repartidas entre resumen, último
evento, sesión nativa y checkpoints. A partir de la segunda tanda, una
sesión cambia de runtime por tanda para incluir handoffs. El flujo ACP
persiste los eventos de cada turno. Cada corrida completa 1 920 prompts.

La espera SQLite comienza al aceptar el trabajo y termina antes de
ejecutar la operación en el worker. La espera de CPU comienza al enviar
la clausura a `spawn_blocking` y termina cuando empieza a ejecutarse.
Los percentiles de lectura corresponden al tiempo total de la llamada.
Los de prompt se miden desde el inicio de envío de su tanda hasta la
respuesta ACP. Los percentiles usan rango más próximo.

## Reproducción de la línea base y la caché

El parche de medición se aplica en una copia desechable de la referencia.
Activa los relojes de SQLite y de los nueve puntos de CPU identificados
en el plan. La ejecución ejercitó los dos puntos de handoff. Los adaptadores
simulados ejecutan toda la carga en local. [Parche de instrumentación](baseline.patch)

```sh
repo=$(pwd)
scratch=$(mktemp -d)
git archive f3f6867 | tar -x -C "$scratch"
cd "$scratch"
git apply "$repo/docs/benchmarks/e5/baseline.patch"

export NEXUS_E5_SECONDS=60
unset NEXUS_E5_CACHE
for run in 1 2 3; do
  cargo test --release --target x86_64-unknown-linux-gnu --locked -p kat0-nexus-acp --test e5_measure -- --nocapture
done

export NEXUS_E5_CACHE=64
for run in 1 2 3; do
  cargo test --release --target x86_64-unknown-linux-gnu --locked -p kat0-nexus-acp --test e5_measure -- --nocapture
done
```

Cada ejecución imprime una línea `E5_RESULT` con las muestras, percentiles
por operación y recuentos sobre 25 ms. El proceso se reinicia entre
corridas para reconstruir la base de datos y la caché.

## Reproducción de la variante WAL

Desde la raíz de una referencia con los lectores WAL, aplicar primero el
parche anterior omitiendo la instrumentación de `store`, y luego el
adaptador de medición para los workers separados. [Parche WAL](wal.patch)

```sh
repo=$(pwd)
scratch=$(mktemp -d)
git archive HEAD | tar -x -C "$scratch"
cd "$scratch"
git apply --exclude='crates/store/*' "$repo/docs/benchmarks/e5/baseline.patch"
git apply "$repo/docs/benchmarks/e5/wal.patch"

export NEXUS_E5_SECONDS=60
unset NEXUS_E5_CACHE
for run in 1 2 3; do
  cargo test --release --target x86_64-unknown-linux-gnu --locked -p kat0-nexus-acp --test e5_measure -- --nocapture
done
```

## Resultados

Tiempos en milisegundos. Cada fila corresponde a una corrida completa.

| Configuración | Corrida | SQLite p50 | SQLite p99 | CPU p50 | CPU p99 | CPU con espera >25 ms |
|---|---:|---:|---:|---:|---:|---:|
| Escritor, 16 entradas | 1 | 0.122 | 183.53 | 0.016 | 0.139 | 0/155 |
| Escritor, 16 entradas | 2 | 0.122 | 176.79 | 0.016 | 0.112 | 0/155 |
| Escritor, 16 entradas | 3 | 0.124 | 187.41 | 0.016 | 0.168 | 0/155 |
| Escritor, 64 entradas | 1 | 0.121 | 178.99 | 0.015 | 0.168 | 0/155 |
| Escritor, 64 entradas | 2 | 0.122 | 178.89 | 0.017 | 0.141 | 0/155 |
| Escritor, 64 entradas | 3 | 0.118 | 183.87 | 0.016 | 0.224 | 0/155 |
| WAL, 16 entradas | 1 | 0.209 | 0.98 | 0.016 | 0.133 | 0/155 |
| WAL, 16 entradas | 2 | 0.217 | 1.02 | 0.017 | 0.135 | 0/155 |
| WAL, 16 entradas | 3 | 0.200 | 0.94 | 0.018 | 0.152 | 0/155 |

Mediana de los percentiles por corrida, de extremo a extremo.

| Operación | Escritor 16 p50 · p99 | Escritor 64 p50 · p99 | WAL 16 p50 · p99 |
|---|---:|---:|---:|
| Prompt | 251.35 · 872.09 | 247.56 · 876.94 | 18.64 · 580.27 |
| FTS5 | 32.71 · 85.31 | 31.60 · 81.90 | 26.59 · 51.58 |
| Resumen | 32.83 · 85.98 | 31.28 · 80.54 | 0.03 · 0.97 |
| Último evento | 30.09 · 83.59 | 29.84 · 80.58 | 0.04 · 1.03 |
| Sesión nativa | 28.84 · 80.96 | 27.54 · 77.54 | 0.12 · 1.12 |
| Checkpoints | 26.38 · 78.27 | 26.18 · 78.34 | 0.12 · 1.19 |

En el grupo WAL, la tabla de cola SQLite corresponde al escritor. El
p50 de su espera subió de aproximadamente 0,12 a 0,20–0,22 ms mientras
el p99 cayó de 177–187 ms a 0,94–1,02 ms. La latencia de extremo a
extremo de FTS5 y de prompt bajó en las tres corridas.

La cola de los lectores registró 22,3–23,7 ms de p50 y 197–238 ms de
p99 sobre 2 011 operaciones por corrida: 1 920 búsquedas FTS5 de la
carga y 91 de handoff. Entre 866 y 931 de ellas, un 43–46 %, esperaron
más de 25 ms. Ese p99 es unas cuatro veces el p99 de extremo a extremo
de FTS5, que incluye la espera en cola de las 1 920 búsquedas de la
carga. Esto indica que la cola larga se concentra en las búsquedas de
handoff, que llegan con la ráfaga de cada tanda y forman parte del p99
del prompt.

Las filas WAL corresponden a la selección del lector con menos
búsquedas en curso. Una primera serie con selección rotatoria
(`wal_round_robin` en las muestras) obtuvo 216–222 ms de p99 en los
lectores, entre 881 y 915 esperas de más de 25 ms y 528–567 ms de p99 de
prompt. Los rangos se solapan con los de la serie final, así que el
reparto no explica la cola: la explica la profundidad de cada ráfaga,
de 32 búsquedas o más para cuatro lectores. La selección por carga se
conserva porque evita encolar detrás de un lector ocupado por una
búsqueda larga. [Muestras agregadas](results.json)

## Decisiones

- **P-2.** Activar hasta cuatro lectores WAL para la búsqueda FTS5.
  Incluye el recall y la recuperación de contexto del handoff. Cada
  búsqueda va al lector con menos búsquedas en curso. El escritor
  conserva los listados, las lecturas de políticas y la auditoría.
- **P-6.** Conservar 16 entradas de caché. Con 64 entradas caben las
  34 sentencias de `prepare_cached` del store, y aun así la capacidad redujo
  solo unos 4,5 ms la mediana del p99 del worker y hasta unos 5,5 ms las de las
  consultas frecuentes. El p99 del prompt subió de 872 a 877 ms en la
  mediana de las tres corridas. Los datos no justifican ampliar la caché.
- **CPU.** Conservar la admisión actual del pool bloqueante. Ninguna de
  las 465 tareas de handoff observadas en la línea base esperó más de 25 ms.
  La carga solo ejercitó los dos puntos de `turn/handoff.rs`. Los otros
  siete puntos instrumentados no recibieron muestras: `commands.rs`,
  `permissions/authority.rs`, `redaction.rs`,
  `session_handlers/images.rs`, `terminal_output.rs` y los dos de
  `mcp/src/output.rs`. Su espera queda sin medir.
