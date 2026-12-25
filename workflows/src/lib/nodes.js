// Output of a node that may not have run on this path.
function out(name) {
  try { return $(name).isExecuted ? $(name).first().json : null; } catch (e) { return null; }
}
