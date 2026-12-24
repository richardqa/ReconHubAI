import React from 'react';

function StatisticsCard({ title, value, icon, trend }) {
  return (
    <div className={`statistics-card ${trend}`}>
      <div className="icon">{icon}</div>
      <h3>{title}</h3>
      <h2>{value}</h2>
      <div className="trend">{trend === 'up' ? '↑' : trend === 'down' ? '↓' : ''}</div>
    </div>
  );
}

export default StatisticsCard;
