
"""
ReconHub AI - CPE Evaluation Engine

Motor inicial para interpretar CPE 2.2 / 2.3
y evaluar configuraciones lógicas de NVD.
"""

import re
from functools import reduce


TRUE = "TRUE"
FALSE = "FALSE"
UNKNOWN = "UNKNOWN"
# Equivalencias explícitas de fabricantes CPE.
# Son reglas locales revisadas, no equivalencias oficiales universales.

CPE_VENDOR_ALIASES = {
    ("vsftpd", "vsftpd_project", "vsftpd"): {
        "reason": "Fabricante identificado con distinto nombre entre Nmap y NVD",
        "status": "manual_reviewed"
    }
}


def vendors_match(detected_vendor, reference_vendor, product):
    """
    Comprueba coincidencia exacta o equivalencia explícita.
    La equivalencia requiere fabricante, referencia y producto.
    """

    if detected_vendor == reference_vendor:
        return True, "EXACT_MATCH"

    alias_key = (
        detected_vendor,
        reference_vendor,
        product
    )

    if alias_key in CPE_VENDOR_ALIASES:
        return True, "VENDOR_ALIAS_MATCH"

    return False, "VENDOR_MISMATCH"

def parse_cpe(cpe_string):
    if not cpe_string or not isinstance(cpe_string, str):
        return None

    cpe_string = cpe_string.strip()

    result = {
        "format": None,
        "part": None,
        "vendor": None,
        "product": None,
        "version": "*",
        "update": "*",
        "edition": None,
        "language": None,
        "sw_edition": None,
        "target_sw": None,
        "target_hw": None,
        "other": None,
    }

    # CPE 2.2: cpe:/a:vendor:product:version
    if cpe_string.startswith("cpe:/"):
        parts = cpe_string[5:].split(":")

        if len(parts) < 3:
            return None

        result["format"] = "2.2"
        result["part"] = parts[0]
        result["vendor"] = parts[1]
        result["product"] = parts[2]

        fields = [
            "version", "update", "edition", "language"
        ]

        for field, value in zip(fields, parts[3:]):
            result[field] = value or "*"

        return result

    # CPE 2.3: cpe:2.3:part:vendor:product:version:...
    if cpe_string.startswith("cpe:2.3:"):
        parts = cpe_string.split(":")

        if len(parts) != 13:
            return None

        fields = [
            "part", "vendor", "product", "version",
            "update", "edition", "language", "sw_edition",
            "target_sw", "target_hw", "other"
        ]

        result["format"] = "2.3"

        for field, value in zip(fields, parts[2:]):
            result[field] = value or "*"

        return result

    return None

def normalize_component(value):
    if value is None:
        return ""

    return value.lower().strip()


def compare_versions(detected, reference):
    """
    Comparación numérica inicial.

    Se devolverá None cuando no sea posible comparar.
    No pretende resolver todos los esquemas de versionado.
    """

    if not detected or not reference:
        return None

    def extract(value):
        parts = re.findall(r"\d+", value)

        if not parts:
            return None

        return tuple(int(x) for x in parts)

    left = extract(detected)
    right = extract(reference)

    if left is None or right is None:
        return None

    length = max(len(left), len(right))

    left += (0,) * (length - len(left))
    right += (0,) * (length - len(right))

    if left < right:
        return -1

    if left > right:
        return 1

    return 0


def combine_results(operator, results):
    """
    Lógica de tres estados para AND y OR.
    """

    if not results:
        return UNKNOWN

    if operator == "AND":
        if FALSE in results:
            return FALSE
        if UNKNOWN in results:
            return UNKNOWN
        return TRUE

    if operator == "OR":
        if TRUE in results:
            return TRUE
        if UNKNOWN in results:
            return UNKNOWN
        return FALSE

    return UNKNOWN
def compare_version_numbers(version_a, version_b):
    """
    Compara versiones numéricas separadas por puntos.
    Devuelve:
       -1 si A < B
        0 si A = B
        1 si A > B
     None si no puede compararlas con seguridad.
    """

    if not version_a or not version_b:
        return None

    try:
        parts_a = version_a.split(".")
        parts_b = version_b.split(".")

        # Solo acepta componentes numéricos.
        if not all(part.isdigit() for part in parts_a + parts_b):
            return None

        numbers_a = [int(part) for part in parts_a]
        numbers_b = [int(part) for part in parts_b]

        max_length = max(len(numbers_a), len(numbers_b))

        numbers_a += [0] * (max_length - len(numbers_a))
        numbers_b += [0] * (max_length - len(numbers_b))

        if numbers_a < numbers_b:
            return -1

        if numbers_a > numbers_b:
            return 1

        return 0

    except (ValueError, AttributeError):
        return None

def evaluate_cpe_match(
    detected_cpe,
    criteria,
    version_start_including=None,
    version_start_excluding=None,
    version_end_including=None,
    version_end_excluding=None
):
    detected = parse_cpe(detected_cpe)
    reference = parse_cpe(criteria)

    if not detected or not reference:
        return UNKNOWN

    # 1. Comparar tipo y producto.
    for field in ("part", "product"):
        expected = reference.get(field, "*")
        actual = detected.get(field, "*")

        if expected not in ("*", "-") and actual != expected:
            return FALSE

        if actual in (None, "*", "-") and expected not in ("*", "-"):
            return UNKNOWN

    # 2. Comparar fabricante mediante regla controlada.
    expected_vendor = reference.get("vendor", "*")
    actual_vendor = detected.get("vendor", "*")
    product = reference.get("product", "*")

    if expected_vendor not in ("*", "-"):
        if actual_vendor in (None, "*", "-"):
            return UNKNOWN

        vendor_ok, vendor_status = vendors_match(
            actual_vendor,
            expected_vendor,
            product
        )

        if not vendor_ok:
            return FALSE

    # 3. Obtener versión detectada.
    actual_version = detected.get("version", "*")

    if actual_version in (None, "*", "-"):
        return UNKNOWN

    # 4. Comparar versión exacta.
    expected_version = reference.get("version", "*")

    if expected_version not in ("*", "-"):
        if actual_version != expected_version:
            return FALSE

    # 5. Comparar actualización.
    expected_update = reference.get("update", "*")
    actual_update = detected.get("update", "*")

    if expected_update not in ("*", "-"):
        if actual_update in (None, "*", "-"):
            return UNKNOWN

        if actual_update != expected_update:
            return FALSE

    # 6. Evaluar límites inferiores.
    if version_start_including:
        result = compare_version_numbers(
            actual_version,
            version_start_including
        )

        if result is None:
            return UNKNOWN

        if result < 0:
            return FALSE

    if version_start_excluding:
        result = compare_version_numbers(
            actual_version,
            version_start_excluding
        )

        if result is None:
            return UNKNOWN

        if result <= 0:
            return FALSE

    # 7. Evaluar límites superiores.
    if version_end_including:
        result = compare_version_numbers(
            actual_version,
            version_end_including
        )

        if result is None:
            return UNKNOWN

        if result > 0:
            return FALSE

    if version_end_excluding:
        result = compare_version_numbers(
            actual_version,
            version_end_excluding
        )

        if result is None:
            return UNKNOWN

        if result >= 0:
            return FALSE

    return TRUE

def negate_result(result):
    if result == TRUE:
        return FALSE

    if result == FALSE:
        return TRUE

    return UNKNOWN


def evaluate_cpe_inventory_match(cpe_match, detected_cpes):
    """
    Evalúa un criterio CPE de NVD contra el inventario detectado.

    Admite equivalencias explícitas de fabricantes.
    Mantiene UNKNOWN cuando no existe evidencia suficiente.
    """

    criteria = cpe_match.get("criteria")

    if not criteria:
        return UNKNOWN

    bounds = {
        "version_start_including": cpe_match.get("versionStartIncluding"),
        "version_start_excluding": cpe_match.get("versionStartExcluding"),
        "version_end_including": cpe_match.get("versionEndIncluding"),
        "version_end_excluding": cpe_match.get("versionEndExcluding"),
    }

    reference = parse_cpe(criteria)

    if not reference:
        return UNKNOWN

    matching_products = []
    results = []

    for detected_cpe in detected_cpes:
        detected = parse_cpe(detected_cpe)

        if not detected:
            continue

        # Comparar tipo y producto.
        same_product = True

        for field in ("part", "product"):
            expected = reference.get(field, "*")
            actual = detected.get(field, "*")

            if expected not in ("*", "-") and actual != expected:
                same_product = False
                break

        if not same_product:
            continue

        # Comparar fabricante con equivalencias controladas.
        expected_vendor = reference.get("vendor", "*")
        actual_vendor = detected.get("vendor", "*")
        product = reference.get("product", "*")

        if expected_vendor not in ("*", "-"):
            vendor_ok, vendor_status = vendors_match(
                actual_vendor,
                expected_vendor,
                product
            )

            if not vendor_ok:
                continue

        matching_products.append(detected_cpe)

        result = evaluate_cpe_match(
            detected_cpe,
            criteria,
            **bounds
        )

        results.append(result)

    if not matching_products:
        return UNKNOWN

    if TRUE in results:
        return TRUE

    if UNKNOWN in results:
        return UNKNOWN

    return FALSE

def evaluate_nvd_node(node, detected_cpes):
    """
    Evalúa recursivamente un nodo de configuraciones NVD.
    Procesa cpeMatch, children, AND, OR y negate.
    """

    if not isinstance(node, dict):
        return UNKNOWN

    results = []

    # Evaluar criterios CPE del nodo.
    for cpe_match in node.get("cpeMatch", []):
        results.append(
            evaluate_cpe_inventory_match(
                cpe_match,
                detected_cpes
            )
        )

    # Evaluar nodos hijos recursivamente.
    for child in node.get("children", []):
        results.append(
            evaluate_nvd_node(child, detected_cpes)
        )

    if not results:
        return UNKNOWN

    operator = node.get("operator", "OR").upper()

    result = combine_results(operator, results)

    if node.get("negate", False):
        result = negate_result(result)

    return result

def evaluate_nvd_node_detailed(node, detected_cpes):
    """
    Evalúa un nodo NVD y separa:
    - Aplicabilidad de la configuración.
    - Componentes marcados como vulnerables.
    - Candidatos que requieren revisión.
    """

    results = []
    evidence = []
    vulnerable_candidates = []

    if not isinstance(node, dict):
        return {
            "applicability": UNKNOWN,
            "evidence": [],
            "vulnerable_candidates": [],
            "confirmed_vulnerable_components": []
        }

    # Evaluar los criterios CPE del nodo.
    for cpe_match in node.get("cpeMatch", []):
        match_result = evaluate_cpe_inventory_match(
            cpe_match,
            detected_cpes
        )

        results.append(match_result)

        item = {
            "criteria": cpe_match.get("criteria"),
            "vulnerable": cpe_match.get("vulnerable", False),
            "result": match_result
        }

        evidence.append(item)

        # Solo los criterios vulnerable=true pueden atribuir
        # la vulnerabilidad a un componente.
        if cpe_match.get("vulnerable", False) is True:
            if match_result in (TRUE, UNKNOWN):
                vulnerable_candidates.append(item)

    # Evaluar recursivamente los nodos hijos.
    for child in node.get("children", []):
        child_result = evaluate_nvd_node_detailed(
            child,
            detected_cpes
        )

        results.append(child_result["applicability"])
        evidence.extend(child_result["evidence"])
        vulnerable_candidates.extend(
            child_result["vulnerable_candidates"]
        )

    if not results:
        applicability = UNKNOWN
    else:
        operator = node.get("operator", "OR").upper()
        applicability = combine_results(operator, results)

    # Aplicar negación lógica.
    # Una condición negada no atribuye por sí misma
    # una vulnerabilidad al componente.
    if node.get("negate", False):
        applicability = negate_result(applicability)
        vulnerable_candidates = []

    confirmed = []

    # Solo atribuimos componentes si toda la configuración
    # evaluada resulta TRUE.
    if applicability == TRUE:
        confirmed = [
            item for item in vulnerable_candidates
            if item["result"] == TRUE
        ]

    return {
        "applicability": applicability,
        "evidence": evidence,
        "vulnerable_candidates": vulnerable_candidates,
        "confirmed_vulnerable_components": confirmed
    }

def evaluate_nvd_configurations(configurations, detected_cpes):
    """
    Evalúa las configuraciones alternativas de NVD.

    - Cada nodo respeta su operador AND/OR y su negate.
    - Los nodos de una configuración respetan el operador
      de configuración, si está definido.
    - Las configuraciones alternativas se combinan con OR.
    - Se conserva la lógica tri-state TRUE/FALSE/UNKNOWN.
    """

    if not configurations:
        return {
            "applicability": UNKNOWN,
            "evidence": [],
            "vulnerable_candidates": [],
            "confirmed_vulnerable_components": []
        }

    configuration_results = []

    for configuration in configurations:
        node_results = []

        for node in configuration.get("nodes", []):
            node_results.append(
                evaluate_nvd_node_detailed(node, detected_cpes)
            )

        if not node_results:
            continue

        # Combinar nodos según el operador de configuración.
        operator = configuration.get("operator", "OR").upper()

        applicability = combine_results(
            operator,
            [item["applicability"] for item in node_results]
        )

        # Aplicar negación a nivel de configuración, si existe.
        if configuration.get("negate", False):
            applicability = negate_result(applicability)

        evidence = [
            evidence
            for item in node_results
            for evidence in item["evidence"]
        ]

        # No atribuir vulnerabilidades a configuraciones negadas.
        if configuration.get("negate", False):
            candidates = []
            confirmed = []
        else:
            candidates = [
                candidate
                for item in node_results
                for candidate in item["vulnerable_candidates"]
            ]

            confirmed = (
                [
                    component
                    for item in node_results
                    for component in item["confirmed_vulnerable_components"]
                ]
                if applicability == TRUE
                else []
            )

        configuration_results.append({
            "applicability": applicability,
            "evidence": evidence,
            "vulnerable_candidates": candidates,
            "confirmed_vulnerable_components": confirmed
        })

    if not configuration_results:
        return {
            "applicability": UNKNOWN,
            "evidence": [],
            "vulnerable_candidates": [],
            "confirmed_vulnerable_components": []
        }

    # Las configuraciones son alternativas.
    applicability = combine_results(
        "OR",
        [
            item["applicability"]
            for item in configuration_results
        ]
    )

    return {
        "applicability": applicability,
        "evidence": [
            evidence
            for item in configuration_results
            for evidence in item["evidence"]
        ],
        "vulnerable_candidates": [
            candidate
            for item in configuration_results
            for candidate in item["vulnerable_candidates"]
        ],
        "confirmed_vulnerable_components": [
            component
            for item in configuration_results
            for component in item["confirmed_vulnerable_components"]
        ]
    }
