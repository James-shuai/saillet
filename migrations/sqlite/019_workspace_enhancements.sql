ALTER TABLE registry_repositories ADD COLUMN description TEXT NOT NULL DEFAULT '';
ALTER TABLE applications ADD COLUMN default_registry_repository_id TEXT NOT NULL DEFAULT '';
ALTER TABLE applications ADD COLUMN default_image_tag TEXT NOT NULL DEFAULT '';
