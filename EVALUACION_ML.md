# Evaluación de modelos ML - Blue Team

## Objetivo
Comparar el modelo Isolation Forest actual con un modelo experimental.

## Dataset
- 1.440 ventanas sintéticas.
- Ventanas temporales de 60 segundos.
- 360 normales.
- 1.080 sospechosas.
- 4 escenarios: normal, fuerza bruta, escaneo y errores de servidor.
- Separación de entrenamiento y evaluación por session_id.
- 234 ventanas normales utilizadas para entrenar el experimental.
- 432 ventanas utilizadas para evaluar.

## Resultados

| Métrica | Actual | Experimental |
|---|---:|---:|
| Accuracy | 70,8 % | 69,4 % |
| Precision sospechosos | 70,8 % | 89,2 % |
| Recall sospechosos | 100 % | 64,7 % |
| F1 sospechosos | 82,9 % | 75,0 % |
| Falsos positivos | 126 | 24 |
| Falsos negativos | 0 | 108 |

## Conclusiones
El modelo actual clasifica todas las ventanas como anomalías en esta evaluación, por lo que genera demasiados falsos positivos.

El modelo experimental reduce los falsos positivos, pero no detecta una parte importante de los escenarios sospechosos.

Ninguno de los modelos se considera validado para bloqueo automático.

## Decisión
- Mantener el modelo actual sin modificaciones.
- Conservar el experimental como candidato.
- Mantener las reglas tradicionales del SIEM.
- Utilizar las detecciones ML como apoyo para generar alertas.
- No activar bloqueos automáticos basados exclusivamente en ML.

## Limitaciones
La evaluación utiliza datos sintéticos y etiquetas definidas por escenario. Es una prueba experimental reproducible, no una validación con tráfico real independiente.
