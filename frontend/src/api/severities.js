export default class Severity {
  static CRITICAL = new Severity("CRITICAL", "Crítica")
  static HIGH = new Severity("HIGH", "Alta")
  static MEDIUM = new Severity("MEDIUM", "Media")
  static LOW = new Severity("LOW", "Baja")
  static ALL = [this.CRITICAL, this.HIGH, this.MEDIUM, this.LOW]

  constructor(id, name) {
    this.id = id
    this.name = name
  }
}
