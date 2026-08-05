// The other half of the cycle. See definition_beats_declaration.cpp.

void here_is_the_body() {
  // Nothing to throw, so this is a candidate - but only for a run that looks
  // at this body rather than at the declaration in the other unit.
}

void reaches_across();

void closes_the_cycle() { reaches_across(); }
