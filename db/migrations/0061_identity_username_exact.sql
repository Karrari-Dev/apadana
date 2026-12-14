DROP INDEX identity_admin_username_fold;
CREATE UNIQUE INDEX identity_admin_username ON identity_admins (username);
