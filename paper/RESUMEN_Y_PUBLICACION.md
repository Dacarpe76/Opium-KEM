# Guía de Publicación y Protección de Copyright — Artículo *Opium*

Tu manuscrito académico completo en formato **LaTeX** (listo para compilar a PDF y enviar) está en:
- `paper/opium_pqc_paper.tex`

---

## 1. Cómo publicar conservando el 100% de tu Copyright

En publicaciones científicas, las editoriales tradicionales suelen pedirte firmar un *Copyright Transfer Agreement* (cesión de derechos). **Evítalo** si quieres conservar tu copyright íntegro. Estas son las vías oficiales en criptografía y matemáticas donde **tú mantienes el 100% de tu copyright**:

1. **IACR Cryptology ePrint Archive** (`https://eprint.iacr.org`) — *Paso 1 obligatorio*
   - Es el archivo de referencia mundial en criptografía (gratis, sin cesión de copyright).
   - **Ventaja clave:** te da una **marca temporal pública oficial** (prioridad de autoría) en 24–48 horas, manteniendo tú todos los derechos de autor.
2. **arXiv (`cs.CR` — Cryptography and Security)** (`https://arxiv.org`)
   - Selecciona la licencia **"arXiv.org perpetual, non-exclusive license to distribute"** (tú conservas el 100% del copyright).
3. **Revistas con revisión por pares donde conservas tu Copyright (sin ceder derechos):**
   - **IACR Communications in Cryptology (CiC)** (`https://cic.iacr.org`): revista oficial de la IACR, acceso abierto diamante (**0 € de coste**), el autor conserva el copyright (licencia CC-BY 4.0).
   - **IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES)** (`https://tches.iacr.org`): ideal para el enfoque de implementación Rust + auditoría de canal lateral temporal (`0.60x → 0.99x`), **0 €** y copyright retenido por el autor.
   - **Journal of Cryptographic Engineering (Springer)** / **Designs, Codes and Cryptography**: revisa la opción de autor-copyright o publica primero el preprint en ePrint/arXiv conservando el copyright de tu versión y del código fuente.

---

## 2. Qué debes rellenar antes de enviarlo
Abre `paper/opium_pqc_paper.tex` y sustituye solo estos 3 campos en la cabecera:
1. `Daniel \text{[Apellidos]}` → tu nombre completo (aparece en el autor y en el aviso de Copyright).
2. `contacto@dominio.com` → tu correo electrónico de contacto.
3. Si publicas el código en GitHub/GitLab bajo licencia propietaria o dual, añade el enlace en la sección `Copyright and Reproducibility`.

## 3. Cómo generar el PDF
Si tienes `pdflatex` instalado (o subiendo `opium_pqc_paper.tex` a [Overleaf](https://www.overleaf.com)):
```bash
pdflatex paper/opium_pqc_paper.tex
pdflatex paper/opium_pqc_paper.tex
```
