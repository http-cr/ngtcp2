module Ngtcp2
  # How validating a network path ended.
  enum PathValidationResult
    Success = 0
    Failure = 1
    Aborted = 2
  end
end
