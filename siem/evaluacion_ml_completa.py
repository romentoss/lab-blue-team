import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import (
    confusion_matrix,
    classification_report,
    precision_score,
    recall_score,
    f1_score,
    accuracy_score
)

BASE = Path(__file__).resolve().parent / "models"
BASE.mkdir(exist_ok=True)

MODELO_ACTUAL = BASE / "isolation_forest.joblib"
MODELO_EXPERIMENTAL = BASE / "isolation_forest_experimental.joblib"
DATASET = BASE / "evaluacion_ml_dataset.csv"

FEATURES = [
    "total",
    "fallos",
    "errores_4xx",
    "errores_5xx",
    "endpoints",
    "usuarios",
    "tiempo_medio",
    "metodos"
]

rng = np.random.default_rng(42)


def generar_muestra(tipo, sesion, ventana):
    if tipo == "normal":
        total = int(rng.integers(3, 25))
        fallos = int(rng.integers(0, 2))
        e4 = int(rng.integers(0, 3))
        e5 = int(rng.integers(0, 2))
        endpoints = int(rng.integers(1, 6))
        usuarios = int(rng.integers(1, 4))
        tiempo = float(rng.uniform(20, 180))
        metodos = int(rng.integers(1, 4))
        label = 0

    elif tipo == "fuerza_bruta":
        total = int(rng.integers(8, 35))
        fallos = int(rng.integers(5, 25))
        e4 = int(rng.integers(3, 20))
        e5 = 0
        endpoints = int(rng.integers(1, 3))
        usuarios = int(rng.integers(1, 4))
        tiempo = float(rng.uniform(1, 100))
        metodos = int(rng.integers(1, 3))
        label = 1

    elif tipo == "escaneo":
        total = int(rng.integers(15, 60))
        fallos = int(rng.integers(0, 3))
        e4 = int(rng.integers(8, 35))
        e5 = int(rng.integers(0, 3))
        endpoints = int(rng.integers(6, 20))
        usuarios = int(rng.integers(1, 3))
        tiempo = float(rng.uniform(10, 250))
        metodos = int(rng.integers(2, 5))
        label = 1

    else:
        total = int(rng.integers(40, 100))
        fallos = int(rng.integers(0, 4))
        e4 = int(rng.integers(0, 5))
        e5 = int(rng.integers(5, 30))
        endpoints = int(rng.integers(2, 8))
        usuarios = int(rng.integers(1, 5))
        tiempo = float(rng.uniform(250, 1500))
        metodos = int(rng.integers(1, 4))
        label = 1

    return {
        "session_id": sesion,
        "window": ventana,
        "scenario": tipo,
        "label": label,
        "total": total,
        "fallos": fallos,
        "errores_4xx": e4,
        "errores_5xx": e5,
        "endpoints": endpoints,
        "usuarios": usuarios,
        "tiempo_medio": round(tiempo, 2),
        "metodos": metodos
    }


def generar_dataset():
    filas = []
    escenarios = [
        "normal",
        "fuerza_bruta",
        "escaneo",
        "errores_servidor"
    ]

    for escenario in escenarios:
        for numero in range(120):
            sesion = f"{escenario}_{numero:03d}"

            for ventana in range(3):
                filas.append(
                    generar_muestra(escenario, sesion, ventana)
                )

    df = pd.DataFrame(filas)
    df.to_csv(DATASET, index=False)
    return df


def evaluar(nombre, modelo, X, y):
    pred_raw = modelo.predict(X)
    pred = np.where(pred_raw == -1, 1, 0)

    print(f"\n========== {nombre} ==========")
    print("Matriz de confusion:")
    print(confusion_matrix(y, pred, labels=[0, 1]))

    print("\nInforme:")
    print(classification_report(
        y,
        pred,
        labels=[0, 1],
        target_names=["NORMAL", "SOSPECHOSO"],
        zero_division=0
    ))

    print(f"Accuracy:  {accuracy_score(y, pred):.3f}")
    print(f"Precision: {precision_score(y, pred, zero_division=0):.3f}")
    print(f"Recall:    {recall_score(y, pred, zero_division=0):.3f}")
    print(f"F1:        {f1_score(y, pred, zero_division=0):.3f}")


def main():
    print("Generando dataset reproducible...")
    df = generar_dataset()

    print(f"Dataset: {DATASET}")
    print(f"Total de ventanas: {len(df)}")
    print("\nDistribucion:")
    print(df["label"].value_counts().sort_index())

    X = df[FEATURES].astype(float)
    y = df["label"].astype(int)
    grupos = df["session_id"]

    splitter = GroupShuffleSplit(
        n_splits=1,
        test_size=0.30,
        random_state=42
    )

    train_idx, test_idx = next(
        splitter.split(X, y, groups=grupos)
    )

    X_train = X.iloc[train_idx]
    X_test = X.iloc[test_idx]
    y_test = y.iloc[test_idx]

    # El Isolation Forest aprende exclusivamente de ventanas normales.
    train_normales = X_train[
        y.iloc[train_idx].values == 0
    ]

    experimental = IsolationForest(
        n_estimators=200,
        contamination=0.05,
        random_state=42
    )

    experimental.fit(train_normales)
    joblib.dump(experimental, MODELO_EXPERIMENTAL)

    print("\nModelo experimental guardado.")
    print(f"Ventanas de entrenamiento normales: {len(train_normales)}")
    print(f"Ventanas de evaluación: {len(X_test)}")
    print(
        "Sesiones separadas:",
        len(set(grupos.iloc[train_idx]) & set(grupos.iloc[test_idx])) == 0
    )

    evaluar(
        "MODELO EXPERIMENTAL",
        experimental,
        X_test,
        y_test
    )

    if MODELO_ACTUAL.exists():
        actual = joblib.load(MODELO_ACTUAL)
        evaluar("MODELO ACTUAL", actual, X_test, y_test)
    else:
        print("\nNo se encontro el modelo actual.")

    print("\nEvaluacion finalizada.")
    print("IMPORTANTE: dataset sintetico, no equivale a validacion real.")


if __name__ == "__main__":
    main()
