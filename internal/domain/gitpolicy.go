package domain

// RefChange is a complete native Git ref mutation. All future API/MR ref writers
// must pass the same authorization gate and repository write lock as receive-pack.
type RefChange struct {
	OldOID string `json:"old_oid"`
	NewOID string `json:"new_oid"`
	Ref    string `json:"ref"`
}
