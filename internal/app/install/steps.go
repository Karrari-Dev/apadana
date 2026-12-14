package install

func stepIntent(o *ownership, name, intent string) (bool, error) {
	if o == nil || !stepName(name) || !hexLower(intent, 64) {
		return false, ErrInvalid
	}
	for _, s := range o.Steps {
		if s.Name == name {
			if s.Intent != intent {
				return false, ErrDrift
			}
			return false, nil
		}
	}
	if len(o.Steps) >= 64 {
		return false, ErrInvalid
	}
	o.Steps = append(o.Steps, step{name, intent, "planned"})
	return true, nil
}
func stepComplete(o *ownership, name, intent string) (bool, error) {
	if o == nil || !stepName(name) || !hexLower(intent, 64) {
		return false, ErrInvalid
	}
	for i := range o.Steps {
		if o.Steps[i].Name == name {
			if o.Steps[i].Intent != intent {
				return false, ErrDrift
			}
			if o.Steps[i].State == "complete" {
				return false, nil
			}
			if o.Steps[i].State != "planned" {
				return false, ErrDrift
			}
			o.Steps[i].State = "complete"
			return true, nil
		}
	}
	return false, ErrPartial
}
func completed(o ownership, name string) bool {
	for _, s := range o.Steps {
		if s.Name == name {
			return s.State == "complete"
		}
	}
	return false
}
