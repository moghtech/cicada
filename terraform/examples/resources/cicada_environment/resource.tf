resource "cicada_environment" "app" {
  name = "app"
}

# The child environment "app/prod" inherits the secrets of "app".
resource "cicada_environment" "prod" {
  name   = "prod"
  parent = cicada_environment.app.id
  # Each secret keeps its 20 newest checkpoints without a name.
  checkpoint_retention = 20
}
