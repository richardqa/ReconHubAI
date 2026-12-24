import React from 'react';

function AssetRow({ name, ip, os, ports, status }) {
  return (
    <tr>
      <td>{name}</td>
      <td>{ip}</td>
      <td>{os}</td>
      <td>{ports.join(', ')}</td>
      <td>{status}</td>
    </tr>
  );
}

export default AssetRow;
