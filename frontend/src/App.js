import React, { useState, useEffect } from 'react';
import axios from 'axios';
import './App.css';
// Bar chart ke liye naye component import karo
import { Chart as ChartJS, ArcElement, Tooltip, Legend, CategoryScale, LinearScale, BarElement, Title } from 'chart.js';
import { Bar } from 'react-chartjs-2';
import { MapContainer, TileLayer, Marker, Popup, Tooltip as LeafletTooltip } from 'react-leaflet'; 
import 'leaflet/dist/leaflet.css';
import L from 'leaflet';
import icon from 'leaflet/dist/images/marker-icon.png';
import iconShadow from 'leaflet/dist/images/marker-shadow.png';
import Modal from 'react-modal';

// Naye chart components register karo
ChartJS.register(ArcElement, Tooltip, Legend, CategoryScale, LinearScale, BarElement, Title);

let DefaultIcon = L.icon({ iconUrl: icon, shadowUrl: iconShadow, iconAnchor: [12, 41] });
L.Marker.prototype.options.icon = DefaultIcon;
Modal.setAppElement('#root'); 

const API_URL = 'http://localhost:7071/api/getSocLogs';

// === Bar chart ke liye naya helper function ===
const createChartData = (label, data) => {
  const labels = data.map(item => Object.values(item)[0]); // Pehla column (User, IP, Action)
  const counts = data.map(item => item.Count);
  
  return {
    labels,
    datasets: [
      {
        label: label,
        data: counts,
        backgroundColor: 'rgba(97, 218, 251, 0.6)',
        borderColor: '#61dafb',
        borderWidth: 1,
      },
    ],
  };
};

const barOptions = {
  indexAxis: 'y', // Horizontal bar chart
  responsive: true,
  maintainAspectRatio: false,
  plugins: {
    legend: { display: false },
    title: { display: false },
  },
  scales: {
    x: { ticks: { color: '#fff', beginAtZero: true } },
    y: { ticks: { color: '#fff' } },
  },
};
// =============================================

function App() {
  // State ko naye data structure ke hisaab se update kiya
  const [logs, setLogs] = useState({ highSeverityLogs: [], liveActivityLogs: [], leaderboards: { topCallers: [], topIps: [], topDenied: [] }, ipLocations: [] });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [timeRange, setTimeRange] = useState('P1D'); 
  const [modalIsOpen, setModalIsOpen] = useState(false);
  const [selectedCaller, setSelectedCaller] = useState('');
  const [drilldownLogs, setDrilldownLogs] = useState([]);
  const [drilldownLoading, setDrilldownLoading] = useState(false);

  useEffect(() => {
    const fetchLogs = async (currentTimeRange) => {
      try {
        if (!modalIsOpen) setLoading(true);
        const response = await axios.get(`${API_URL}?time=${currentTimeRange}`);
        setLogs(response.data);
        setLoading(false);
        setError(null);
      } catch (err) {
        setError(err.message);
        setLoading(false);
      }
    };

    fetchLogs(timeRange);
    const intervalId = setInterval(() => fetchLogs(timeRange), 45000); 
    return () => clearInterval(intervalId);
  }, [timeRange, modalIsOpen]);

  const handleCallerClick = async (callerEmail) => { 
    if (!callerEmail) return;
    setSelectedCaller(callerEmail); 
    setModalIsOpen(true); 
    setDrilldownLoading(true); 
    try {
      const response = await axios.get(`${API_URL}?caller=${callerEmail}`);
      setDrilldownLogs(response.data); 
      setDrilldownLoading(false);
    } catch (err) {
      setError(err.message);
      setDrilldownLoading(false);
    }
  };

  // Naya chart data
  const topCallersData = createChartData('Top Users', logs.leaderboards.topCallers);
  const topIpsData = createChartData('Top IPs', logs.leaderboards.topIps);
  const topDeniedData = createChartData('Top Denied Actions', logs.leaderboards.topDenied);


  if (loading && !modalIsOpen) { 
    return <div className="App-header"><h1>SOC Dashboard</h1><p>Loading data from Azure...</p></div>;
  }
  
  return (
    <div className="App">
      <header className="App-header">
        <h1>☁️ Cloud-SOC Dashboard ☁️</h1>
        <p>Real-time Threat Monitoring from Azure</p>
        <div className="time-filter-buttons">
          <button onClick={() => setTimeRange('PT1H')}>Last 1 Hour</button>
          <button onClick={() => setTimeRange('PT6H')}>Last 6 Hours</button>
          <button onClick={() => setTimeRange('P1D')}>Last 24 Hours</button>
          <button onClick={() => setTimeRange('P7D')}>Last 7 Days</button>
        </div>
        {error && <p className="error-message">Error: {error}</p>}
      </header>

      {/* === NAYA DASHBOARD LAYOUT === */}
      <div className="dashboard-grid">
        
        {/* Row 1: Map (Pehle jaisa) */}
        <div className="log-container map-container grid-span-2">
           <h2>Live Global Threat Map</h2>
           <MapContainer center={[20, 0]} zoom={2} style={{ height: '400px', width: '100%' }}>
             <TileLayer url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png" attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors &copy; <a href="https://carto.com/attributions">CARTO</a>'/>
             {logs.ipLocations.map((ip, index) => (
               <Marker key={index} position={[ip.lat, ip.lon]}>
                 <LeafletTooltip direction="top" offset={[0, -20]} opacity={1}>
                    <strong>IP: {ip.ip}</strong>
                 </LeafletTooltip>
                 <Popup><b>IP:</b> {ip.ip}<br /><b>City:</b> {ip.city}<br /><b>Country:</b> {ip.country}</Popup>
               </Marker>
             ))}
           </MapContainer>
         </div>
        
        {/* Row 2: High Severity Feed (Naya Feature 1) */}
        <div className="log-container critical-alert grid-span-2">
          <h2>🔥 High-Severity Threat Feed (Top 100)</h2>
          <div className="table-wrapper"> 
            <table>
              <thead>
                  <tr>
                      <th>Time</th>
                      <th>Who Did It (Admin)</th>
                      <th>Threat Type</th>
                      <th>IP Address</th>
                  </tr>
              </thead>
              <tbody>
                {logs.highSeverityLogs.length === 0 ? ( <tr><td colSpan="4">No high-severity threats detected. (Good!)</td></tr> ) : (
                  logs.highSeverityLogs.map((log, index) => (
                    <tr key={index}>
                      <td>{new Date(log.TimeGenerated).toLocaleString()}</td>
                      <td className="clickable-caller" onClick={() => handleCallerClick(log.Caller)}>
                        {log.Caller} 🔍
                      </td>
                      <td className="action-details-cell">{log.ThreatType}</td>
                      <td>{log.CallerIpAddress}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Row 3, Column 1: Leaderboards (Naya Feature 3) */}
        <div className="log-container leaderboard-container">
          <h2>📈 SOC Leaderboards</h2>
          <div className="chart-wrapper">
            <h3>Top 5 Active Users</h3>
            <Bar options={barOptions} data={topCallersData} />
          </div>
          <div className="chart-wrapper">
            <h3>Top 5 Noisy IPs</h3>
            <Bar options={barOptions} data={topIpsData} />
          </div>
          <div className="chart-wrapper">
            <h3>Top 5 Denied Actions</h3>
            <Bar options={barOptions} data={topDeniedData} />
          </div>
        </div>

        {/* Row 3, Column 2: Live Firehose (Naya Feature 2) */}
        <div className="log-container informational-box">
          <h2>📡 Live Activity Firehose (Top 100)</h2>
          <div className="table-wrapper">
            <table>
              <thead>
                  <tr>
                      <th>Time</th>
                      <th>Who Did It (Caller)</th>
                      <th>Action (Operation)</th>
                  </tr>
              </thead>
              <tbody>
                {logs.liveActivityLogs.length === 0 ? ( <tr><td colSpan="3">No general activity detected.</td></tr> ) : (
                  logs.liveActivityLogs.map((log, index) => (
                    <tr key={index}>
                      <td>{new Date(log.TimeGenerated).toLocaleString()}</td>
                      <td className="clickable-caller" onClick={() => handleCallerClick(log.Caller)}>
                        {log.Caller} 🔍
                      </td>
                      <td className="action-details-cell">{log.OperationNameValue}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Modal (Drilldown) - Pehle jaisa */}
      <Modal
        isOpen={modalIsOpen}
        onRequestClose={() => setModalIsOpen(false)}
        style={{
          overlay: { 
            backgroundColor: 'rgba(0, 0, 0, 0.75)',
            zIndex: 1000 
          },
          content: {
            backgroundColor: '#282c34',
            color: 'white',
            border: '1px solid #61dafb',
            borderRadius: '8px',
            width: '80%',
            maxWidth: '1000px',
            margin: 'auto',
            inset: '40px',
            zIndex: 1001
          }
        }}
      >
        <h2>User Activity Drilldown 🔍</h2>
        <p>Showing last 24 hours of activity for: <strong>{selectedCaller}</strong></p>
        <button className="modal-close-button" onClick={() => setModalIsOpen(false)}>Close</button>
        <div className="modal-log-container">
          {drilldownLoading ? ( <p>Loading activity...</p> ) : (
            <table>
              <thead>
                <tr>
                  <th>Time</th><th>Action (Operation)</th><th>Status</th><th>Resource Group</th><th>IP Address</th>
                </tr>
              </thead>
              <tbody>
                {drilldownLogs.length === 0 ? (
                  <tr><td colSpan="5">No activity found for this user in the last 24 hours.</td></tr>
                ) : (
                  drilldownLogs.map((log, index) => (
                    <tr key={index}>
                      <td>{new Date(log.TimeGenerated).toLocaleString()}</td>
                      <td>{log.OperationNameValue}</td>
                      {log.ActivityStatusValue === 'Success' ? (
                        <td style={{ color: '#75f0a0' }}>{log.ActivityStatusValue}</td>
                      ) : (
                        <td style={{ color: '#ff6b6b' }}>{log.ActivityStatusValue}</td>
                      )}
                      <td>{log.ResourceGroup}</td>
                      <td>{log.CallerIpAddress}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}
        </div>
      </Modal>

    </div>
  );
}

export default App;