# VFA en español

[Read this in English](README.md)

**Una hoja firmada que acompaña un hallazgo de seguridad y dice qué se comprobó, qué falta y dónde están las pruebas.**

Es como la revisión técnico-mecánica de un carro, pero para fallos de seguridad. No garantiza que el fallo sea real: deja ver cuánto trabajo hay detrás y quién responde por él.

## El problema

Alguien escribe: "encontré un fallo crítico en tu sistema". Puede haberlo comprobado durante seis horas o haberlo generado con IA en seis segundos. Los dos reportes se ven iguales, y quien los recibe pierde horas averiguando cuál es cuál.

## Para quién sirve

- **Si recibes reportes:** sabes cuáles mirar primero.
- **Si buscas fallos:** demuestras que hiciste la tarea.
- **Si contratas una auditoría:** puedes pedir hallazgos con pruebas, no solo un PDF.
- **Si auditas con IA:** lo que no se comprobó queda escrito.

## Cómo funciona

Antes de reportar, intentas destruir tu propio hallazgo con siete preguntas:

| | Pregunta | Si la respuesta es sí |
|---|---|---|
| **R1** | ¿Lo que cito no existe? | Es inventado |
| **R2** | ¿El atacante no puede llegar hasta ahí? | No es explotable |
| **R3** | ¿Ya hay un control que lo frena? | Ya está mitigado |
| **R4** | ¿Solo pasa en mi laboratorio? | Es un efecto del entorno |
| **R5** | ¿A veces ocurre y a veces no? | No es confiable |
| **R6** | ¿El impacto es menor de lo que digo? | Está exagerado |
| **R7** | ¿Es un comportamiento intencional? | No es una debilidad |

El resultado sale de las respuestas, no de la opinión de quien reporta:

- **`confirmed`**: superó R1, R2, R4 y R6, ninguna otra lo tumbó y se reprodujo siempre, con tres intentos o más. Solo aquí se permite poner severidad.
- **`needs_validation`**: todavía falta comprobar algo, y dice qué. Es un resultado honesto, no un fracaso.
- **`rejected`**: al menos una pregunta lo tumbó.

## Un caso real: funciona, y aun así se rechaza

OWASP Juice Shop es una aplicación vulnerable a propósito, hecha para practicar. Uno de sus fallos se reprodujo 3 de 3 veces. El resultado es `rejected`: el proyecto lo puso ahí intencionalmente (R7). **Que algo funcione no lo convierte en un hallazgo.**

Está [completo](examples/v0.2/rejected-intended-juice-shop.json), con su [evidencia](examples/v0.2/evidence/rejected-intended-juice-shop) y [firmado](examples/signed/juice-shop.dsse.json).

## Y uno confirmado: un fallo del propio VFA

La primera versión del verificador debía impedir que alguien se revisara a sí mismo y figurara como revisor independiente. Bastaba con esconder un carácter invisible en el nombre para engañarla. Se reprodujo 5 de 5 veces en dos sistemas, superó las siete preguntas y está corregido desde la v0.1.1. **El primer hallazgo que este formato confirmó es suyo.**

Está [completo](examples/v0.2/confirmed-self-invisible-identity.json), con su [evidencia](examples/v0.2/evidence/confirmed-self-invisible-identity). Los demás ejemplos son ilustrativos.

## Pruébalo

Necesitas Git y Python 3. En Linux o macOS:

```bash
git clone https://github.com/TroyanoCEH/vfa-spec
cd vfa-spec
python3 -m venv .venv
source .venv/bin/activate
pip install jsonschema cryptography
python3 reference/verify_vfa.py --schema schema --key examples/signed/producer.pub --evidence-dir examples/v0.2/evidence examples/signed/juice-shop.dsse.json
```

Debes ver:

```
✓ PASS  examples/signed/juice-shop.dsse.json
    verdict: computed=rejected  asserted=rejected
    level:   L1  (signature verified)

1/1 conformant
```

Ahora cambia cualquier archivo de la evidencia y repite el último comando: lo rechaza.

## Crea la tuya

1. Copia el [ejemplo de Juice Shop](examples/v0.2/rejected-intended-juice-shop.json) y reemplaza sus datos por los tuyos.
2. Guarda tus pruebas en una carpeta, por ejemplo `evidencia`, y anota en `evidence` el nombre y el SHA-256 de cada archivo.
3. Crea tu clave y firma:

```bash
python3 reference/sign_vfa.py keygen miclave
python3 reference/sign_vfa.py sign hallazgo.json --key miclave.key --out hallazgo.dsse.json --evidence-dir evidencia
```

Si algo está incompleto o no cuadra, el programa se niega a firmar y dice qué falta.

`miclave.key` es secreta: no la compartas ni la subas a un repositorio. Quien recibe tu reporte solo necesita `miclave.pub`, obtenida por un canal en el que confíe.

## Lo que no hace

- **No prueba que el fallo sea real.** Comprueba que el expediente esté completo, sea coherente y no haya cambiado desde la firma.
- **No impide mentir.** Alguien puede declarar algo falso, pero queda firmado y en un campo concreto que se puede contrastar.
- **No es un estándar oficial.** Es un borrador abierto.

## Ayúdame a romperlo

Si encuentras un reporte falso que pase como válido, o un hallazgo real que no se pueda expresar, [abre un issue](https://github.com/TroyanoCEH/vfa-spec/issues). No publiques ahí fallos sin corregir de terceros.

Los detalles técnicos están en la [especificación](SPEC.md), en inglés. Si esta página y la especificación no coinciden, vale la especificación.
