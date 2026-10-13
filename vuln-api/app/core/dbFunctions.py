from sqlalchemy import Float
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.functions import GenericFunction

class DwellDays(GenericFunction):
    type = Float
    name = "dwell_days"
    inherit_cache = True

class TotalAgeDays(GenericFunction):
    type = Float
    name = "total_age_days"
    inherit_cache = True

@compiles(DwellDays, "sqlite")
def _dwell_sqlite(element, compiler, **kw):
    first_seen, last_seen = list(element.clauses)
    return(
        f"(julianday({compiler.process(last_seen, **kw)})"
        f" - julianday({compiler.process(first_seen, **kw)}))"
    )

@compiles(TotalAgeDays, "sqlite")
def _age_sqlite(element, compiler, **kw):
    (first_seen,) = list(element.clauses)
    return f"(julianday('now') - julianday({compiler.process(first_seen, **kw)}))"
