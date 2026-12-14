import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Paper from "@mui/material/Paper";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableContainer from "@mui/material/TableContainer";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import type { MCPConsentPageData } from "../types";

type MCPConsentPageProps = {
  data: MCPConsentPageData;
};
export default function MCPConsentPage({ data }: MCPConsentPageProps) {
  const rows: [string, string][] = [
    ["Client", data.clientName || "(unnamed)"],
    ["Client ID", data.clientId],
    ["Redirects to", data.redirectUri],
    ["MCP server", data.routeUrl],
  ];
  if (data.scopes?.length) {
    rows.push(["Scopes", data.scopes.join(" ")]);
  }

  return (
    <Box sx={{ maxWidth: 540, mx: "auto", px: 2, textAlign: "center" }}>
      <Typography variant="h5" gutterBottom sx={{ fontWeight: "bold" }}>
        Authorize this MCP client?
      </Typography>
      <Typography variant="body2" sx={{ mb: 3 }}>
        The client will be able to use the MCP server on your behalf. Authorize it only if you
        started this request and recognize where it redirects to.
      </Typography>
      <TableContainer component={Paper} sx={{ mb: 3 }}>
        <Table size="small" aria-label="client details">
          <TableBody>
            {rows.map(([label, value]) => (
              <TableRow key={label}>
                <TableCell component="th" scope="row" sx={{ whiteSpace: "nowrap" }}>
                  {label}
                </TableCell>
                <TableCell sx={{ wordBreak: "break-all" }}>{value}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>
      <Stack
        component="form"
        method="POST"
        direction="row"
        spacing={2}
        sx={{ justifyContent: "center" }}
      >
        <input type="hidden" name="auth_req_id" value={data.authReqId} />
        <Button size="small" type="submit" name="confirm" value="false" variant="outlined">
          Deny
        </Button>
        <Button size="small" type="submit" name="confirm" value="true" variant="contained">
          Authorize
        </Button>
      </Stack>
    </Box>
  );
}
