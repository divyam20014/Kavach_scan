import { Anchor } from "@mantine/core";
import { Link } from "react-router-dom";

export const projectLink = (id: string) => (
  <Anchor component={Link} to={`/projects/${id}`} size="sm">
    {id.slice(0, 12)}…
  </Anchor>
);
