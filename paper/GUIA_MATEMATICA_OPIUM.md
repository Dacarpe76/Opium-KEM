# Guía Matemática Completa de Opium-KEM (Paso a Paso)
**Autor:** Daniel Carballa Peón  
**Objetivo:** Entender de principio a fin, con ejemplos concretos y sin saltos mágicos, todas las matemáticas que hacen post-cuántico a **Opium-KEM** (para dominarlo y poder defender el artículo ante cualquier revisor).

---

## Lección 1: El terreno de juego — Qué hace exactamente un ordenador cuántico

### 1.1 El Algoritmo de Shor (el asesino de RSA y Curvas Elípticas)
- Un ordenador clásico tarda tiempo exponencial en factorizar un número grande $N = p \cdot q$ o en hallar $k$ dada $g^k \bmod p$.
- **Shor (1994)** descubrió que ambos problemas esconden una **periodicidad** (una función $f(x) = g^x \bmod N$ que se repite cada $r$ pasos).
- La **Transformada Cuántica de Fourier (QFT)** detecta periodos en tiempo polinómico $O((\log N)^3)$.
- **Regla de oro:** cualquier criptosistema cuya seguridad se reduzca a encontrar un periodo oculto en un grupo abeliano (*Abelian Hidden Subgroup Problem*) **muere** ante un ordenador cuántico.

### 1.2 El Algoritmo de Grover (búsqueda sin estructura)
- Si tienes una caja negra (como `AES-256` o `SHA3-256`) sin atajos matemáticos, buscar una llave entre $N = 2^{256}$ posibilidades cuesta $O(N)$ clásicamente.
- **Grover (1996)** acelera esa búsqueda a $O(\sqrt{N}) = 2^{128}$.
- **Consecuencia:** un cifrado simétrico de 256 bits (`ChaCha20-Poly1305`) y un hash de 256 bits (`SHA3-256`) siguen teniendo **128 bits de seguridad post-cuántica** ($2^{128} \approx 3{,}4 \times 10^{38}$ operaciones, físicamente inalcanzable).

---

## Lección 2: Por qué el Grupo de Heisenberg $H_3(\mathbb{Z}_p)$ NO sirve (y cómo se demuestra)

En el ideario inicial se pensó: *"Si Shor rompe grupos abelianos, usemos un grupo no abeliano como $H_3(\mathbb{Z}_p)$"*.
- Sus elementos son matrices:
  $$M(x, y, z) = \begin{pmatrix} 1 & x & z \\ 0 & 1 & y \\ 0 & 0 & 1 \end{pmatrix} \pmod p$$
- Al multiplicar dos matrices:
  $$M(x_1, y_1, z_1)\cdot M(x_2, y_2, z_2) = M(x_1 + x_2,\; y_1 + y_2,\; z_1 + z_2 + x_1 y_2)$$
- **La trampa mortal:** aunque $AB \neq BA$ (porque $x_1 y_2 \neq x_2 y_1$), las dos primeras coordenadas **se suman linealmente**. Por inducción:
  $$M(x, y, z)^k = M\!\left(k\cdot x,\; k\cdot y,\; k\cdot z + \frac{k(k-1)}{2}xy\right) \pmod p$$
- Si te dan $g = M(x,y,z)$ y $h = g^k = M(h_x, h_y, h_z)$, basta hacer **una sola división modular**:
  $$k \equiv h_x \cdot x^{-1} \pmod p$$
- **Resultado:** en vez de tardar millones de años, tu PC lo rompió en **0,88 milisegundos**. Lección clave: *no abeliano* no significa *difícil*.

---

## Lección 3: Cerradura 1 — Retículos y Module-LWE (`ML-KEM-512`)

### 3.1 El anillo de polinomios $R_q = \mathbb{Z}_{3329}[x]/(x^{256} + 1)$
- Un elemento de $R_q$ es un polinomio de grado $< 256$ con coeficientes enteros entre $0$ y $3328$:
  $$a(x) = a_0 + a_1 x + \dots + a_{255} x^{255}$$
- **¿Por qué dividir por $x^{256} + 1$ y NO por $x^{256} - 1$?**
  - Al multiplicar dos polinomios, cuando aparece $x^{256}$, usamos la regla $x^{256} \equiv -1$ (multiplicación *negacíclica*).
  - $x^{256} + 1$ es **irreducible** sobre $\mathbb{Q}$ (polinomio ciclotómico $\Phi_{512}$).
  - En cambio, $x^{256} - 1$ se factoriza en $(x - 1)(x + 1)\cdots$: si evaluases todo en $x = 1$, ¡el sistema entero colapsaría a un escalar trivial!

### 3.2 El problema difícil: Learning With Errors (LWE)
- **Sin ruido (FÁCIL):** si te doy una matriz pública $\mathbf{A}$ y $\mathbf{t} = \mathbf{A}\cdot\mathbf{s}$, cualquiera despeja $\mathbf{s}$ en microsegundos con eliminación de Gauss (álgebra lineal básica).
- **Con ruido pequeño (DIFÍCIL — LWE):** añadimos un vector de error minúsculo $\mathbf{e}$ (coeficientes en $\{-3, -2, -1, 0, 1, 2, 3\}$ sacados de una distribución binomial centrada $\mathrm{CBD}_3$):
  $$\mathbf{t} = \mathbf{A}\cdot\mathbf{s} + \mathbf{e} \pmod{3329}$$
  Ese ruido pequeño **destruye la eliminación de Gauss**: cuando intentas despejar $\mathbf{s}$, los errores se multiplican y explotan caóticamente.
- **Cómo descifra quien tiene $\mathbf{s}$:**
  - El emisor genera un secreto efímero pequeño $\mathbf{r}$ y ruidos pequeños $\mathbf{e}_1, e_2$, y envía:
    $$\mathbf{u} = \mathbf{A}^T \mathbf{r} + \mathbf{e}_1, \qquad v = \mathbf{t}^T \mathbf{r} + e_2 + \text{Encode}(m)$$
    donde cada bit de $m$ se codifica como $0$ (si es `0`) o $\lfloor q/2 \rfloor = 1665$ (si es `1`).
  - El receptor calcula:
    $$v - \mathbf{s}^T \mathbf{u} = (\mathbf{e}^T \mathbf{r} + e_2 - \mathbf{s}^T \mathbf{e}_1) + \text{Encode}(m)$$
  - Como $\mathbf{s}, \mathbf{r}, \mathbf{e}, \mathbf{e}_1, e_2$ son todos **pequeños**, el término de ruido combinado es mucho menor que $1665 / 2 \approx 832$. Si el coeficiente está cerca de $0$ el bit es `0`; si está cerca de $1665$, el bit es `1`.
- **Por qué resiste ordenadores cuánticos:** no hay periodo oculto para Shor; se reduce a encontrar el vector más corto en un retículo de **512 dimensiones** ($k \cdot n = 2 \cdot 256$), donde los mejores algoritmos cuánticos siguen siendo exponenciales.

---

## Lección 4: Cerradura 2 — Códigos Correctores y QC-MDPC (`BIKE-L1`)

Esta cerradura vive en un universo matemático completamente distinto: **aritmética binaria** ($\mathbb{F}_2$, donde $1 + 1 = 0$, es decir, `XOR`).

### 4.1 El anillo binario $\mathcal{R} = \mathbb{F}_2[x]/(x^{12323} - 1)$
- Cada elemento es una cadena de $12323$ bits.
- $r = 12323$ es un primo especial donde $2$ es raíz primitiva módulo $r$: esto garantiza que **cualquier polinomio de peso impar** ($d = 71$ unos) tiene **inverso multiplicativo exacto** $h_0^{-1} \bmod (x^r - 1)$ (que calculamos con el algoritmo de Euclides extendido).

### 4.2 La trampilla asimétrica
- **Clave privada:** dos polinomios muy dispersos $(h_0, h_1)$, cada uno con solo $d = 71$ unos entre $12323$ bits.
- **Clave pública:** un polinomio **denso** (parece ruido 50% ceros, 50% unos):
  $$h = h_1 \cdot h_0^{-1} \pmod{x^{12323} - 1}$$
- **Cifrado:** el emisor elige un vector de error aleatorio $(e_0, e_1)$ con exactamente $t = 134$ unos en total y envía el síndrome:
  $$s = e_0 \oplus (e_1 \cdot h)$$
  Para un atacante, recuperar $(e_0, e_1)$ desde $s$ y $h$ es el **Problema de Decodificación de Síndromes (NP-completo)**.
- **Descifrado (la magia de la trampilla):** el receptor multiplica $s$ por su secreto disperso $h_0$:
  $$s_{\text{priv}} = s \cdot h_0 = e_0 \cdot h_0 \oplus e_1 \cdot h_1$$
  Como $h_0$ y $h_1$ son muy dispersos (solo 71 unos), cada bit erróneo de $(e_0, e_1)$ activa muchas comprobaciones de paridad en $s_{\text{priv}}$. El decodificador **Black-Gray-Flip (BGF)** cuenta cuántas paridades falla cada posición (UPC) y voltea los bits que superan el umbral $T(S)$ durante 5 iteraciones fijas (sin salida temprana, lo que eliminó nuestra fuga temporal de `0.60x` → `0.99x`), recuperando $(e_0, e_1)$ con exactitud.

---

## Lección 5: Fujisaki–Okamoto (IND-CCA2) y el Combinador Híbrido

### 5.1 ¿Por qué no basta con cifrar? (Ataques activos CCA2)
- Si un atacante te envía textos cifrados modificados para ver cuáles fallan y cuáles no, puede ir adivinando tu clave secreta (ataques de reacción).
- **Transformación Fujisaki–Okamoto (FO):** al descifrar, el receptor **re-cifra** el mensaje recuperado $m'$ de forma determinista para obtener $ct'$ y comprueba en tiempo constante (`subtle`) si $ct' == ct$.
  - Si coincide → devuelve la llave buena $K_{\text{ok}}$.
  - Si **no** coincide (aunque solo cambie 1 bit) → devuelve silenciosamente una llave pseudoaleatoria secreta $K_{\text{rej}} = \mathrm{SHAKE256}(z \parallel ct)$ (rechazo implícito).

### 5.2 Por qué el combinador es `SHA3-256(dom || ss1 || ss2 || ss3 || ct1 || ct2 || ct3 || H(pk))`
- Si hicieras solo `ss1 XOR ss2`, un atacante que rompa una cerradura podría manipular partes del ciphertext y romper IND-CCA2.
- Al concatenar los 3 secretos **y vincular los 3 ciphertexts y el hash de las claves públicas** dentro de `SHA3-256`, se demuestra el **Teorema de preservación IND-CCA2**: aunque un ordenador cuántico rompa `X25519` (o incluso 2 de las 3 cerraduras a la vez), mientras **una sola** siga en pie, la clave final $K$ es indistinguible de azar puro.

---

## Lección 6: Firma basada en Hash (`Merkle-WOTS+`)
- Usa **cero álgebra**: solo cadenas repetidas de `SHA3-256`.
- Cada byte del hash del mensaje se parte en 2 nibbles de 4 bits (valores de `0` a `15`). Para firmar un dígito $d \in [0, 15]$, aplicas `SHA3-256` exactamente $d$ veces sobre la clave secreta de esa cadena.
- Quien verifica aplica `SHA3-256` las $15 - d$ veces restantes y comprueba que llega a la clave pública de la hoja y que la ruta de hashes sube hasta la **raíz del árbol de Merkle**.
- El **checksum** de 3 dígitos impide que un atacante avance cadenas para falsificar un mensaje con dígitos mayores (si sube un dígito del mensaje, el checksum baja y exigiría invertir `SHA3-256`, lo cual es imposible).

---

*Cuando quieras repasar cualquiera de estas 6 lecciones con ejemplos numéricos pequeños (a mano con $n=4, q=17$, etc.), lo hacemos paso a paso.*
