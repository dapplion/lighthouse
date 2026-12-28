import LeafCounterProofs.ConcurrencyControls
import LeafCounterProofs.NonVacuity

-- Each line must name only `propext`, `Classical.choice` and `Quot.sound`. A `sorry` anywhere
-- under a theorem shows up here as `sorryAx`.
#print axioms LeafCounterProofs.no_leaf_signed_twice
#print axioms LeafCounterProofs.every_leaf_is_in_the_key
#print axioms LeafCounterProofs.signed_leaves_are_on_disk
#print axioms LeafCounterProofs.out_of_leaves_iff
#print axioms LeafCounterProofs.new_key_starts
#print axioms LeafCounterProofs.a_new_key_signs
#print axioms LeafCounterProofs.Concurrent.no_leaf_signed_twice
#print axioms LeafCounterProofs.Concurrent.threads_have_different_leaves
#print axioms LeafCounterProofs.Concurrent.leaf_is_on_disk_before_it_signs
#print axioms LeafCounterProofs.Concurrent.two_threads_sign
#print axioms LeafCounterProofs.Concurrent.without_the_lock_a_leaf_signs_twice
