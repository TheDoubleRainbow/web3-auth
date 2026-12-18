'use strict';

async function post(path, body) {
  const response = await fetch(path, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Requested-With': 'XMLHttpRequest'
    },
    body: JSON.stringify(body)
  });
  if (!response.ok) throw new Error('Wallet sign-in failed');
  return response;
}

module.exports.signIn = async function() {
  const wallet = window.ethereum;
  if (!wallet || typeof wallet.request !== 'function') throw new Error('Wallet not available');
  const [account] = await wallet.request({ method: 'eth_requestAccounts' });
  if (!account) throw new Error('No wallet account selected');
  const response = await post('/sign-in/challenge', { account });
  const { message, nonce } = await response.json();
  const hex = '0x' + Array.from(new TextEncoder().encode(message), byte => byte.toString(16).padStart(2, '0')).join('');
  const signed = await wallet.request({ method: 'personal_sign', params: [hex, account] });
  await post('/sign-in', { account, signed, nonce });
};
