class Severity {
  static CRITICAL = new Severity("CRITICAL", "Crítica")
  static HIGH = new Severity("HIGH", "Alta")
  static MEDIUM = new Severity("MEDIUM", "Media")
  static LOW = new Severity("LOW", "Baja")
  static UNDER_EVAL = new Severity("-", "En evaluación")
  static UNKNOWN = new Severity("UNKNOWN", "Desconocida")

  constructor(id, name) {
    this.id = id
    this.name = name
  }
}

const all = {
  CRITICAL: Severity.CRITICAL,
  HIGH: Severity.HIGH,
  MEDIUM: Severity.MEDIUM,
  LOW: Severity.LOW
}

function get(id) {
  if (!id) return Severity.UNKNOWN
  if (id == '-') return Severity.UNDER_EVAL
  const sev = all[id.toUpperCase()]
  if (!sev) return Severity.UNKNOWN
  return sev
}

export default { all, get}