"""Fixed-width, evidence-bearing instruction semantics."""
from .models import Expr,Effect,IRInstruction,IRFunction
from .lift import lift_function
__all__=['Expr','Effect','IRInstruction','IRFunction','lift_function']
