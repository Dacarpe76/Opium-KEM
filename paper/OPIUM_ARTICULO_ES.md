# Opium-KEM: Un Método Criptográfico Post-Cuántico Híbrido Multifamilia con Combinador IND-CCA2, Ratchet Simétrico, Autenticación Basada en Hash y Endurecimiento Empírico contra Canales Laterales

**Autor:** Daniel Carballa Peón  
*Copyright © 2026 Daniel Carballa Peón. Todos los derechos reservados. El autor conserva el 100% del copyright sobre este manuscrito y su implementación de referencia.*  
**Fecha:** Diciembre de 2026

---

## Resumen

La aparición prevista de ordenadores cuánticos tolerantes a fallos amenaza todos los criptosistemas de clave pública reducibles al Problema del Subgrupo Oculto (HSP) abeliano —en particular RSA, Diffie-Hellman en cuerpos finitos y la criptografía de curvas elípticas (ECC)— mediante el algoritmo cuántico de Shor en tiempo polinómico. Aunque la estandarización internacional se ha centrado principalmente en retículos estructurados (NIST FIPS 203 / ML-KEM), depender de una única hipótesis de dificultad matemática introduce un riesgo sistémico de concentración. En el extremo opuesto, las construcciones exóticas sin reducción formal suelen fracasar incluso frente a ataques clásicos elementales.

En este artículo presentamos la especificación matemática formal, el análisis de resistencia post-cuántica y la verificación experimental de **Opium-KEM**, un método híbrido de encapsulación de claves (KEM) con defensa en profundidad diseñado para permanecer seguro frente a adversarios clásicos y cuánticos mientras *al menos uno* de sus pilares matemáticos independientes resista.

Primero demostramos algebraica y empíricamente por qué propuestas no abelianas ingenuas basadas en el grupo de Heisenberg $H_3(\mathbb{Z}_p)$ se rompen clásicamente en tiempo $O(\log p)$ ($880{,}5\,\mu\text{s}$ sobre $p = 2^{127}-1$). A continuación formalizamos la arquitectura multifamilia que combina:
1. **Module-LWE** sobre $R_q = \mathbb{Z}_{3329}[x]/(x^{256}+1)$ (familia de retículos),
2. **QC-MDPC** sobre $\mathbb{F}_2[x]/(x^{12323}-1)$ (familia de códigos correctores), y
3. **X25519** con rechazo en tiempo constante de puntos de orden bajo (respaldo clásico),

junto con una variante pura post-cuántica con isogenias **CSIDH-512** y autenticación de origen **Merkle-WOTS+** basada exclusivamente en `SHA3-256`. Asimismo, introducimos un **Ratchet Simétrico Post-Cuántico** que reduce el sobrecoste por mensaje en sesiones continuas en un **98,3%** (de `2.401 B` a `41 B`), combinado con compresión en RAM y relleno a bloques de `64 B` frente a ataques CRIME/BREACH. Finalmente, presentamos una auditoría Red-Team cuantitativa en Rust que verifica maleabilidad (`100%` rechazo), entropía de Shannon (`7,9966 bits/byte`), DFR (`0/100`) y la detección y eliminación de una fuga temporal real en la decodificación QC-MDPC (mejorando el ratio válido/inválido de `0,60x` a `0,99x`).

**Palabras clave:** Criptografía Post-Cuántica, Combinador KEM Híbrido, Module-LWE, QC-MDPC, CSIDH-512, Merkle-WOTS+, Transformación Fujisaki-Okamoto, IND-CCA2, Ratchet Post-Cuántico, Canal Lateral Temporal.

---

## 1. Introducción y Modelo de Amenaza Cuántica

La criptografía asimétrica sustenta la confidencialidad y la autenticidad de las comunicaciones digitales. Sin embargo, la seguridad de los estándares clásicos desplegados actualmente (RSA, DSA, DH, ECDH/X25519) descansa casi exclusivamente en dos problemas de teoría de números: la factorización de enteros (IFP) y el problema del logaritmo discreto (DLP). Ambos son instancias del *Problema del Subgrupo Oculto (HSP) abeliano*.

### 1.1 Impacto real de los ordenadores cuánticos: Shor frente a Grover
1. **Algoritmo de Shor (1994):** emplea la Transformada Cuántica de Fourier (QFT) para hallar el periodo oculto de una función modular en tiempo polinómico $O((\log N)^3)$. Esto rompe por completo RSA, DH y curvas elípticas (incluido X25519) con independencia de cualquier tamaño práctico de clave.
2. **Algoritmo de Grover (1996):** proporciona una aceleración cuadrática $O(\sqrt{N})$ en búsquedas sin estructura sobre un espacio de tamaño $N$. En cifrado simétrico (`ChaCha20`, `AES`) y funciones hash (`SHA3-256`), Grover reduce a la mitad la seguridad efectiva en bits. Por ello, claves simétricas de 256 bits y resúmenes hash de 256 bits conservan ≥ 128 bits de seguridad post-cuántica ($\approx 2^{128}$ operaciones cuánticas, físicamente intratable).

Dado que el tráfico cifrado capturado hoy puede almacenarse para ser descifrado retroactivamente cuando existan ordenadores cuánticos a gran escala (ataque *"capturar ahora, descifrar después"*), la transición a métodos post-cuánticos resulta imperativa.

### 1.2 Por qué es necesaria la defensa en profundidad multifamilia
Confiar en una sola hipótesis post-cuántica conlleva un riesgo estructural: en 2022, SIDH/SIKE —candidato de Ronda 4 del NIST— fue roto clásicamente en minutos mediante isogenias de dimensión superior. Por el contrario, intentar crear esquemas a partir de objetos matemáticos exóticos sin trampilla formal suele producir sistemas rotos incluso clásicamente. **Opium-KEM** resuelve este dilema combinando familias matemáticas independientes y rigurosamente estudiadas bajo un combinador IND-CCA2 formalmente seguro.

---

## 2. Por qué fallan alternativas no abelianas ingenuas: Ruptura de $H_3(\mathbb{Z}_p)$

Una intuición frecuente consiste en sustituir los grupos abelianos (vulnerables a Shor) por un grupo no abeliano sencillo, como el grupo de Heisenberg de dimensión 3 sobre $\mathbb{Z}_p$. Demostramos que ser no abeliano no garantiza dificultad criptográfica.

* **Definición:** $H_3(\mathbb{Z}_p)$ está formado por matrices triangulares superiores unitarias $3 \times 3$ sobre $\mathbb{Z}_p$:
  $$M(x, y, z) = \begin{pmatrix} 1 & x & z \\ 0 & 1 & y \\ 0 & 0 & 1 \end{pmatrix}, \qquad x, y, z \in \mathbb{Z}_p$$
  con producto no conmutativo $M(x_1, y_1, z_1) \cdot M(x_2, y_2, z_2) = M(x_1+x_2,\; y_1+y_2,\; z_1+z_2+x_1 y_2) \pmod p$.

* **Proposición (Ruptura clásica en $O(\log p)$):** Dados $g = M(x,y,z)$ y $h = g^k = M(h_x, h_y, h_z)$ para un exponente secreto $k$, es posible recuperar $k$ clásicamente en $O(\log p)$ operaciones modulares.
* **Demostración:** Dado que $H_3(\mathbb{Z}_p)$ es nilpotente de clase 2, por inducción sobre $k \ge 1$ se cumple:
  $$M(x, y, z)^k = M\!\left(kx,\; ky,\; kz + \frac{k(k-1)}{2}xy\right) \pmod p$$
  Las dos primeras coordenadas son estrictamente lineales en $k$. Si $x \not\equiv 0 \pmod p$, basta calcular $k \equiv h_x \cdot x^{-1} \pmod p$ (o análogamente con $y$ o $z$ si $x \equiv 0$). Una única inversión modular requiere $O(\log p)$ multiplicaciones.

En nuestra implementación en Rust sobre el primo de Mersenne $p = 2^{127} - 1$, un secreto de 126 bits se recupera exactamente en **880,5 µs**. De modo análogo, invariantes topológicos como la homología persistente (TDA) son aplicaciones no inyectivas (muchos-a-uno) incapaces de definir una trampilla única de descifrado, y las isogenias explícitas de alto grado entre superficies K3 resultan computacionalmente inviables.

---

## 3. Fundamentos Matemáticos Post-Cuánticos de Opium-KEM

### 3.1 Pilar 1: Retículos Estructurados — Module-LWE (ML-KEM-512)
Fijamos $n = 256$, $q = 3329$ (primo con $q \equiv 1 \pmod{256}$), rango de módulo $k = 2$ y el anillo polinómico ciclotómico:
$$R_q = \mathbb{Z}_q[x] / (x^{256} + 1)$$
El polinomio $x^{256} + 1 = \Phi_{512}(x)$ es irreducible sobre $\mathbb{Q}$, evitando las proyecciones algebraicas que rompen cocientes reducibles como $\mathbb{Z}_q[x]/(x^n - 1)$.

* **Problema Module-LWE:** Dada una matriz pública uniforme $\mathbf{A} \in R_q^{k \times k}$, un vector secreto pequeño $\mathbf{s} \in R_q^k$ y un ruido pequeño $\mathbf{e} \in R_q^k$ muestreados de la distribución binomial centrada $\mathrm{CBD}_{\eta_1}$ ($\eta_1 = 3$), distinguir $(\mathbf{A}, \mathbf{t} = \mathbf{A}\mathbf{s} + \mathbf{e})$ de un par uniforme $(\mathbf{A}, \mathbf{u})$.
* **Por qué es post-cuántico:** Sin ruido, $\mathbf{t} = \mathbf{A}\mathbf{s}$ se resuelve con eliminación gaussiana. El ruido pequeño $\mathbf{e}$ destruye la linealidad exacta y reduce Module-LWE al problema del vector más corto (Module-SIVP) en retículos de dimensión $k \cdot n = 512$. Los mejores ataques cuánticos (BKZ + Grover) mantienen complejidad exponencial $\approx 2^{0{,}265\beta}$ (Nivel 1 del NIST, claves de `800 B`, ciphertexts de `768 B`).

### 3.2 Pilar 2: Códigos Correctores — QC-MDPC (BIKE Nivel 1)
Consideramos el anillo cíclico binario:
$$\mathcal{R} = \mathbb{F}_2[x] / (x^r - 1), \qquad r = 12323$$
donde $r$ es primo y $2$ es raíz primitiva módulo $r$, garantizando que todo polinomio $h_0$ de peso impar $d = 71$ tiene inverso multiplicativo exacto $h_0^{-1} \in \mathcal{R}$.

* **Trampilla y resistencia cuántica:** La clave privada son dos polinomios dispersos $(h_0, h_1)$ de peso $d = 71$ ($w = 142$), y la clave pública es densa: $h = h_1 h_0^{-1}$. Dado el síndrome $s = e_0 \oplus e_1 \cdot h$ (peso de error total $t = 134$), recuperar $(e_0, e_1)$ se apoya en el problema NP-completo de decodificación de síndromes binarios (complejidad cuántica exponencial $\approx 2^{128}$). Solo quien posee $h_0$ puede calcular el síndrome privado disperso $s_{\mathrm{priv}} = s \cdot h_0 = e_0 h_0 \oplus e_1 h_1$ y decodificarlo mediante el algoritmo iterativo *Black-Gray-Flip* (BGF). No existe reducción conocida entre retículos y códigos.

### 3.3 Pilar 3 (Respaldo Clásico), Pilar 4 (Isogenias CSIDH-512) y Pilar 5 (Firmas Hash)
* **X25519 endurecido (RFC 7748):** capa clásica de `32 B` con detección en tiempo constante (`subtle`) de puntos de orden bajo ($0^{256}$) sustituida por rechazo implícito secreto.
* **CSIDH-512 (variante opcional pura PQC):** acción conmutativa sobre curvas de Montgomery $E_A: y^2 = x^3 + Ax^2 + x$ sobre $\mathbb{F}_p$ ($p = 4\prod_{i=1}^{74}\ell_i - 1$), con claves y ciphertexts de solo `64 B`.
* **Merkle-WOTS+ (solo `SHA3-256`):** autenticación de origen basada exclusivamente en cadenas hash ($w = 16$, $67$ cadenas y árbol Merkle de altura $H = 6$), sin ninguna estructura algebraica atacable por Shor.

---

## 4. Especificación Formal: FO, Combinador IND-CCA2 y Ratchet

Tanto `MlweKem` como `QcMdpcKem` aplican la transformación **Fujisaki-Okamoto (FO)** con rechazo implícito en tiempo constante (`subtle`). La clave de sesión final de 256 bits vincula todos los secretos, todos los ciphertexts y el hash de las claves públicas:
$$K = \mathrm{SHA3\text{-}256}\!\left(\text{dom} \parallel ss_1 \parallel ss_2 \parallel ss_3 \parallel ct_1 \parallel ct_2 \parallel ct_3 \parallel H(pk_1 \parallel pk_2 \parallel pk_3)\right)$$

* **Teorema (Preservación IND-CCA2):** Modelando `SHA3-256` como oráculo aleatorio (o *Split-Key PRF*), si al menos uno de los tres KEM componentes es IND-CCA2 seguro frente a un adversario cuántico polinómico, entonces **Opium-KEM** completo es IND-CCA2 seguro.

### Ratchet Simétrico Post-Cuántico, Compresión en RAM y Mitigación CRIME
1. **Handshake / Re-key (`0x01`, mensaje 0 y cada 20 mensajes):** transporta el Triple-KEM completo (`2.410 B`) y establece la clave de cadena $CK_0$ de 256 bits en RAM.
2. **Ratchet (`0x02`, mensajes 1..19):** deriva $K_i = \mathrm{SHA3\text{-}256}(\text{dom}_{\mathrm{msg}} \parallel CK_i \parallel \text{sid} \parallel i)$, avanza $CK_{i+1} = \mathrm{SHA3\text{-}256}(\text{dom}_{\mathrm{step}} \parallel CK_i)$ y borra $CK_i$ con `zeroize` (*Forward Secrecy*). El sobrecoste cae de **2.401 B a 41 B (−98,3%)**.
3. **Compresión en RAM y relleno de 64 B:** dado que el texto cifrado tiene entropía máxima (`7,9966 bits/byte`) y es incompresible, la compresión `zlib` se aplica únicamente en RAM *antes* de cifrar textos largos (`> 128 B`), seguida de relleno a múltiplos de `64 B` para mitigar ataques de longitud CRIME/BREACH.

---

## 5. Benchmarks Experimentales y Auditoría Red-Team

### Tabla 1: Primitivas individuales y arquitecturas combinadas (Rust `--release`)

| Primitiva / Arquitectura | PK (B) | CT / Sig (B) | KeyGen | Enc / Firmar | Dec / Verif. |
|---|---:|---:|---:|---:|---:|
| Heisenberg $H_3(\mathbb{Z}_p)$ *(refutado)* | — | — | — | — | 880,5 µs *(roto)* |
| X25519 *(Clásico ECC)* | 32 | 32 | 18,6 µs | 64,0 µs | 47,2 µs |
| Module-LWE *(ML-KEM-512)* | 800 | 768 | 237,7 µs | 312,9 µs | 414,0 µs |
| QC-MDPC *(BIKE Nivel 1)* | 1.541 | 1.573 | 5,46 ms | 123,4 µs | 505,0 µs |
| CSIDH-512 *(Isogenias)* | 64 | 64 | 226,45 ms | 459,42 ms | 233,20 ms |
| Merkle-WOTS+ *(Firma Hash)* | 64 | 2.276 | 7,17 ms | 233,0 µs | 224,8 µs |
| **Opium-KEM (`X25519 + MLWE + QC-MDPC`)** | **2.373** | **2.373** | **4,98 ms** | **397,2 µs** | **702,5 µs** |
| Triple PQC puro (`+ CSIDH-512`) | 2.405 | 2.405 | 245,61 ms | 496,52 ms | 237,43 ms |

### Tabla 2: Reducción de tamaño con Ratchet Simétrico + Binario + Compresión en RAM

| Carga útil | Sin Ratchet (v1) | Con Ratchet + Binario (v2) | Ahorro |
|---|---:|---:|---:|
| Texto corto (`"Hola"`, mensajes #1..#19) | 2.427 B | **105 B** | **−95,7%** |
| Sesión de 20 textos cortos *(incl. 1 Handshake)* | 48,5 KB | **4,47 KB** | **−90,8%** |
| Texto largo (`4.000 B`, `zlib` en RAM) | 6.423 B | **~1.449 B** | **−77,4%** |
| Audio AAC (`100 KB`, sin doble Base64) | 135,7 KB | **100,1 KB** | **−26,3%** |

### Auditoría Red-Team y Corrección de Fuga Temporal
* **Maleabilidad (bit-flip en las 10 zonas del sobre, truncamiento y ceros):** `100%` rechazado.
* **IND-CPA (20 cifrados del mismo texto):** distancia de Hamming media = `0,4997` (ideal `0,5000`).
* **Entropía de Shannon (entrada de entropía 0):** `7,9966 bits/byte` (máximo `8,0000`).
* **Estrés DFR (100 rondas):** `0/100` fallos en MLWE y `0/100` en QC-MDPC.
* **Eliminación de fuga temporal en QC-MDPC:** al suprimir la salida temprana del decodificador BGF y recomputar el síndrome uniformemente en las 5 iteraciones paralelas, el ratio válido/inválido pasó de `0,60x` (`687,1 µs` vs. `410,6 µs`) a **`0,99x`** (`1168,9 µs` vs. `1158,1 µs`).

---

## 6. Limitaciones y Trabajo Futuro
1. **Resistencia a ataques de caché:** sustituir la multiplicación dispersa en QC-MDPC por implementaciones *bitsliced* SIMD en tiempo constante para entornos de hardware compartido.
2. **Escalado de firmas hash:** migrar el árbol Merkle de altura $H=6$ a hiperárboles (XMSS$^{\mathrm{MT}}$ / SLH-DSA).
3. **Aceleración NTT:** incorporar Transformada Numérica Teórica (NTT) en tiempo constante en Module-LWE para bajar la latencia por debajo de `40 µs`.

---

*Copyright © 2026 Daniel Carballa Peón. Todos los derechos reservados.*
