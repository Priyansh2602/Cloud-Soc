const { app } = require('@azure/functions');
const { ClientSecretCredential } = require('@azure/identity');
const { LogsQueryClient } = require('@azure/monitor-query');
const axios = require('axios');

// Helper function jo data ko saaf JSON mein badlegi
function parseLogResult(table) {
    const rows = table.rows.map(row => {
        let rowObject = {};
        table.columns.forEach((col, index) => {
            rowObject[col.name] = row[index];
        });
        return rowObject;
    });
    return rows;
}

// Helper function IP data laane ke liye
async function fetchIpLocations(ips, context) {
    const uniqueIps = [...new Set(ips)]; 
    const locations = [];
    for (const ip of uniqueIps) {
        if (ip && ip !== "127.0.0.1" && ip !== "UnknownIP" && !ip.startsWith("192.168") && !ip.startsWith("10.")) {
            try {
                const response = await axios.get(`http://ip-api.com/json/${ip}`);
                if (response.data && response.data.status === 'success') {
                    locations.push({
                        ip: ip, lat: response.data.lat, lon: response.data.lon,
                        city: response.data.city, country: response.data.country,
                    });
                }
            } catch (err) {
                context.log(`Failed to geolocate IP ${ip}: ${err.message}`);
            }
        }
    }
    return locations;
}

// === UPDATED: Sirf ek user ka 24 GHANTE ka data laane ke liye ===
async function fetchDrilldownData(client, workspaceId, caller, context) {
    context.log(`Running drilldown query for caller: ${caller}`);
    const drilldownQuery = `
        AzureActivity
        | where Caller == "${caller}"
        | where TimeGenerated > ago(1d) 
        | project TimeGenerated, OperationNameValue, ActivityStatusValue, ResourceGroup, CallerIpAddress
        | order by TimeGenerated desc
        | take 50
    `;
    const result = await client.queryWorkspace(workspaceId, drilldownQuery, { duration: "P1D" });
    return parseLogResult(result.tables[0]);
}

// === UPDATED: Dashboard ka main data laane ke liye ===
async function fetchDashboardData(client, workspaceId, timeParam, context) {
    context.log(`Running 5 KQL queries for time range: ${timeParam}`);
    const timeWindow = { duration: timeParam }; 

    // List of operations jo hum "High Severity" maante hain
    const highSeverityOps = [
        "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", // Admin Role
        "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE", // Log Tampering
        "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE", // Log Tampering
        "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE", // Firewall Rule Change
        "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/DELETE", // Firewall Rule Change
        "MICROSOFT.AUTHORIZATION/POLICYASSIGNMENTS/DELETE" // Policy Tampering
    ];

    // Query 1: High-Severity Threat Feed (Tera Idea #2)
    const highSeverityQuery = `
        AzureActivity
        | where (OperationNameValue in (dynamic(${JSON.stringify(highSeverityOps)})) or (OperationNameValue contains "delete" and OperationNameValue !contains "Microsoft.Authorization/roleAssignments/delete"))
        | where ActivityStatusValue == "Success"
        | project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ThreatType = OperationNameValue
        | order by TimeGenerated desc | take 100
    `;

    // Query 2: Live Activity Firehose (Tera Idea #1)
    const liveActivityQuery = `
        AzureActivity
        | where ActivityStatusValue == "Success"
        | where OperationNameValue !in (dynamic(${JSON.stringify(highSeverityOps)})) and (OperationNameValue !contains "delete")
        | project TimeGenerated, Caller, OperationNameValue, CallerIpAddress
        | order by TimeGenerated desc | take 100
    `;

    // Query 3: Top 5 Active Users
    const topCallersQuery = `
        AzureActivity
        | where isnotempty(Caller)
        | summarize count() by Caller
        | top 5 by count_ desc
        | project User = Caller, Count = count_
    `;

    // Query 4: Top 5 Noisy IPs
    const topIpsQuery = `
        AzureActivity
        | where isnotempty(CallerIpAddress) and CallerIpAddress != "Unknown"
        | summarize count() by CallerIpAddress
        | top 5 by count_ desc
        | project IP = CallerIpAddress, Count = count_
    `;

    // Query 5: Top 5 Denied Actions
    const topDeniedQuery = `
        AzureActivity
        | where ActivityStatusValue == "Failure"
        | where isnotempty(OperationNameValue)
        | summarize count() by OperationNameValue
        | top 5 by count_ desc
        | project Action = OperationNameValue, Count = count_
    `;

    // Ab 5 queries ek saath chalao
    const [
        highSeverityResult, 
        liveActivityResult, 
        topCallersResult, 
        topIpsResult, 
        topDeniedResult
    ] = await Promise.all([
        client.queryWorkspace(workspaceId, highSeverityQuery, timeWindow),
        client.queryWorkspace(workspaceId, liveActivityQuery, timeWindow), 
        client.queryWorkspace(workspaceId, topCallersQuery, timeWindow),
        client.queryWorkspace(workspaceId, topIpsQuery, timeWindow),
        client.queryWorkspace(workspaceId, topDeniedQuery, timeWindow)
    ]);
    
    const highSeverityLogs = parseLogResult(highSeverityResult.tables[0]);
    const liveActivityLogs = parseLogResult(liveActivityResult.tables[0]);
    const topCallers = parseLogResult(topCallersResult.tables[0]);
    const topIps = parseLogResult(topIpsResult.tables[0]);
    const topDenied = parseLogResult(topDeniedResult.tables[0]);

    // Map ke liye IPs ikattha karo
    const allIps = [
        ...highSeverityLogs.map(log => log.CallerIpAddress),
        ...liveActivityLogs.map(log => log.CallerIpAddress)
    ];

    context.log('Fetching IP geolocations...');
    const ipLocations = await fetchIpLocations(allIps, context);

    // Poora naya package banao
    return {
        highSeverityLogs: highSeverityLogs,
        liveActivityLogs: liveActivityLogs,
        leaderboards: {
            topCallers: topCallers,
            topIps: topIps,
            topDenied: topDenied
        },
        ipLocations: ipLocations
    };
}


// === MAIN HANDLER ===
app.http('getSocLogs', {
    methods: ['GET'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        context.log('JavaScript HTTP trigger function processed a request.');
        try {
            const timeParam = request.query.get('time') || 'P1D';
            const callerParam = request.query.get('caller'); 

            const logAnalyticsWorkspaceId = process.env.LOG_ANALYTICS_WORKSPACE_ID;
            const tenantId = process.env.AZURE_TENANT_ID;
            const clientId = process.env.AZURE_CLIENT_ID;
            const clientSecret = process.env.AZURE_CLIENT_SECRET;

            if (!logAnalyticsWorkspaceId || !tenantId || !clientId || !clientSecret) {
                return { status: 500, body: "Error: Required settings are missing." };
            }

            const credential = new ClientSecretCredential(tenantId, clientId, clientSecret);
            const client = new LogsQueryClient(credential);
            
            let responseData;

            if (callerParam) {
                responseData = await fetchDrilldownData(client, logAnalyticsWorkspaceId, callerParam, context);
            } else {
                responseData = await fetchDashboardData(client, logAnalyticsWorkspaceId, timeParam, context);
            }

            context.log('Successfully fetched data.');
            return {
                status: 200,
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(responseData)
            };

        } catch (err) {
            context.log(`Error: ${err.message}`);
            return {
                status: 500,
                body: `Error processing request: ${err.message}`
            };
        }
    }
});