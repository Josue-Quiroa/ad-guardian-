# Fronteras Estrictas de Ejecución Paralela (Fase 1)

Este documento regula el desarrollo paralelo de los 4 módulos de `ad-guardian` sobre `git worktree` a partir del tag `v0.0-contract-frozen`.

## 1. Matriz de Propiedad Exclusiva

| Agente | Rama Git | Worktree | Escritura Exclusiva (Permitido) | Prohibido Modificar en Fase 1 |
|---|---|---|---|---|
| **Agente 1** | `feat/core-collector` | `..\ad-guardian-wt\collector` | `core-collector/**` | Raíz, `.cargo/`, `.agents/`, `contracts/`, `rules-engine/`, `reporting/`, `tests-fixtures/`, `integration/` |
| **Agente 2** | `feat/rules-engine` | `..\ad-guardian-wt\rules-engine` | `rules-engine/**` | Raíz (`Cargo.toml`, `Cargo.lock`, `ARCHITECTURE.md`, `AGENTS.md`), `.cargo/`, `.agents/`, `contracts/`, `core-collector/`, `reporting/`, `tests-fixtures/`, `integration/` |
| **Agente 3** | `feat/reporting` | `..\ad-guardian-wt\reporting` | `reporting/**` | Raíz (`Cargo.toml`, `Cargo.lock`, `ARCHITECTURE.md`, `AGENTS.md`), `.cargo/`, `.agents/`, `contracts/`, `core-collector/`, `rules-engine/`, `tests-fixtures/`, `integration/` |
| **Agente 4** | `feat/tests-fixtures` | `..\ad-guardian-wt\tests-fixtures` | `tests-fixtures/**` | Raíz, `.cargo/`, `.agents/`, `contracts/`, `core-collector/`, `rules-engine/`, `reporting/`, `integration/` |

## 2. Reglas Operativas en Worktrees

1. **Dependencias Rust congeladas:** `rules-engine/Cargo.toml` y `reporting/Cargo.toml` deben usar únicamente dependencias declaradas en `[workspace.dependencies]` del `Cargo.toml` raíz, sin alterar `Cargo.lock`.
2. **Protocolo RFC de contrato:** Si un agente detecta que necesita un campo nuevo en `contracts/schema.json` o una crate adicional en `Cargo.toml`, **NO** debe editar esos archivos en su rama. Debe detenerse y emitir un RFC al coordinador para evaluar el cambio en `main` y re-basar todos los worktrees.
3. **Pruebas obligatorias por frontera:**
   - **Agente 1:** AST PS 5.1 sin errores, 0 referencias a `ActiveDirectory`/`Get-AD*`, 0 escrituras de AD, y pruebas unitarias con buffers de bytes reales para NetBIOS+`SMB2 NEGOTIATE` y `Registry.pol` (UTF-16LE).
   - **Agente 2:** `cargo test -p rules-engine` y `cargo clippy -p rules-engine -- -D warnings`, verificación de AD-001 (nota explícita de AES), backups con ACL NTFS restringida y sin secretos, escape PS `' -> ''`, y consistencia de `manifest.sha256`.
   - **Agente 3:** `cargo test -p reporting` y `cargo clippy -p reporting -- -D warnings`, verificación de `HtmlSafe`, CSP exacto (`default-src 'none'; style-src 'unsafe-inline'; img-src data:;`), validación de `--logo-path` (solo PNG/JPEG por magic bytes, `<= 1 MB`, rechazo de SVG) y `@media print`.
   - **Agente 4:** Validación Draft 2020-12 de los 4 fixtures, `validate_html_report.py` verificando presencia del `<meta http-equiv="Content-Security-Policy" ...>` exacto, `validate_ps_scripts.ps1` verificando AST/ShouldProcess/ACLs de backup y tests negativos en los 3 validadores.

## 3. Compuerta de Auditoría Pre-Merge (Fase 2)

Antes de hacer merge de cualquier rama a `main`, el coordinador ejecuta la compuerta de fronteras:

```powershell
$branches = @{
    "feat/core-collector" = "^core-collector/"
    "feat/rules-engine"   = "^rules-engine/"
    "feat/reporting"      = "^reporting/"
    "feat/tests-fixtures" = "^tests-fixtures/"
}

foreach ($b in $branches.Keys) {
    $allowed = $branches[$b]
    $violations = git diff --name-only "v0.0-contract-frozen..$b" | Where-Object { $_ -notmatch $allowed }
    if ($violations) {
        throw "Frontera violada en $b : $($violations -join ', ')"
    }
}
```

Cualquier archivo fuera del prefijo asignado bloquea el merge hasta revertirlo en la rama infractora.
