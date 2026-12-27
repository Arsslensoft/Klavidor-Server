import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import { useState } from 'react';
import { createDevicesApi, type DeviceEntryDto } from '@/api/devices';
import { signOut } from '@/app/actions';
import { readEvery } from '@/app/readEvery';
import { api, configQuery, session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { vaultCrypto } from '@/crypto-port';
import { placementQuery } from '@/features/failover/queries';
import { sharingCrypto } from '@/sharing/crypto';
import { DevicesView } from './DevicesView';
import { type ApprovalRow, approveRequest, keptElsewhere, leaveThisBrowser, loadApprovals, otherDevices, trustThisBrowser } from './devicesModel';
import { describeAccountError } from './errors';
import { useApprovalProof } from './useApprovalProof';
import { useRun } from './useRun';
import { ProofMailProvider, ProofSecretKeyProvider } from './proofMail';
import { SignInRequestsCard } from './SignInRequestsCard';
import type { UiProof } from './ProofInput';

const devicesApi = createDevicesApi(api);

export default function Devices() {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const state = useSessionState(session);
  const config = useQuery(configQuery);
  // Which of the account's vaults other servers keep too, for what a sign-out can't reach.
  const placement = useQuery(placementQuery);
  const approvals = useQuery({
    queryKey: ['devices', 'approvals'],
    queryFn: () => loadApprovals(devicesApi),
    refetchInterval: 10_000,
  });
  // Shown with each request, for the new device's fingerprint to be compared with. It needs the
  // account's private keys, which this browser opened when it unlocked.
  const fingerprint = useQuery({
    queryKey: ['own-fingerprint'],
    queryFn: () => vaultCrypto.ownFingerprint(),
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });
  // Read again like the requests: an app connected from this page shows up while it is open.
  const devices = useQuery({
    queryKey: ['devices', 'list'],
    queryFn: () => devicesApi.devices(),
    refetchInterval: readEvery(10_000),
  });
  const keyCopy = useQuery({ queryKey: ['devices', 'key-copy'], queryFn: () => devicesApi.keyCopy() });
  const { run, pending, error } = useRun(describeAccountError);
  const proofs = useApprovalProof(run);
  // Set while this browser signs itself out, so nothing else is pressed meanwhile.
  const [leaving, setLeaving] = useState(false);

  async function change<T>(action: () => Promise<T>): Promise<void> {
    await run(action);
    await queryClient.invalidateQueries({ queryKey: ['devices'] });
  }

  // The address the server is set up with, which is what an app needs. The page's own address is
  // not a stand-in: behind a proxy it may be another one, so Connect waits for the answer.
  const address = config.data?.domain;

  async function signOutThisBrowser() {
    if (leaving) return;
    const device = state.deviceId;
    setLeaving(true);
    try {
      await leaveThisBrowser(
        {
          signOutDevice: (id) => devicesApi.signOut(id),
          endSession: () => signOut({ server: false }),
          goToSignIn: () => navigate({ to: '/sign-in' }),
        },
        device,
      );
    } finally {
      setLeaving(false);
    }
  }

  // The other device first: once this browser is signed out it can sign nobody out.
  async function signOutBoth(device: DeviceEntryDto, approver: DeviceEntryDto) {
    const rest = [device, approver].filter((one) => !one.current);
    const done = await run(async () => {
      for (const one of rest) await devicesApi.signOut(one.id);
      return true;
    });
    await queryClient.invalidateQueries({ queryKey: ['devices'] });
    if (done && rest.length < 2) await signOutThisBrowser();
  }

  async function approve(row: ApprovalRow, proof?: UiProof): Promise<boolean> {
    const account = state.userId;
    if (!account) return false;
    const done = await run(async () => {
      const wired = proof === undefined ? undefined : await proofs.wire(proof);
      await approveRequest({ api: devicesApi, crypto: sharingCrypto }, row, account, wired);
      return true;
    });
    await queryClient.invalidateQueries({ queryKey: ['devices'] });
    return done === true;
  }

  const view = (
    <DevicesView
      address={address}
      addressFailed={config.isError}
      approvals={approvals.data}
      approvalsError={approvals.error ? describeAccountError(approvals.error) : undefined}
      ownFingerprint={fingerprint.isError ? null : fingerprint.data}
      others={
        devices.data === undefined
          ? devices.isError
            ? null
            : undefined
          : devices.data === null
            ? null
            : otherDevices(devices.data, state.deviceId)
      }
      keyCopy={keyCopy.data}
      cryptoAvailable={sharingCrypto.available}
      trustAvailable={sharingCrypto.available && sharingCrypto.canWrapForThisDevice !== false}
      busy={pending || leaving}
      elsewhere={keptElsewhere(placement.data)}
      error={error}
      approvalProof={proofs.approval}
      requestsCard={<SignInRequestsCard proof={proofs.approval} />}
      current={devices.data?.find((device) => device.current || device.id === state.deviceId)}
      onApprove={approve}
      onDeny={(id) => void change(() => devicesApi.deny(id))}
      onSignOut={(device) => void change(() => devicesApi.signOut(device.id))}
      onSignOutThisBrowser={() => void signOutThisBrowser()}
      onSignOutBoth={(device, approver) => void signOutBoth(device, approver)}
      onSignOutOthers={() => {
        const list = devices.data ? otherDevices(devices.data, state.deviceId) : [];
        void change(async () => {
          for (const device of list) await devicesApi.signOut(device.id);
        });
      }}
      onTrust={() => {
        const account = state.userId;
        const device = state.deviceId;
        if (!account || !device) return;
        void change(() =>
          trustThisBrowser(
            { api: devicesApi, crypto: sharingCrypto, keyVersion: () => vaultCrypto.ownKeyVersion() },
            account,
            device,
          ),
        );
      }}
      onUntrust={() => void change(() => devicesApi.deleteKeyCopy())}
      onUntrustDevice={(device) => void change(() => devicesApi.untrustDevice(device.id))}
    />
  );

  return (
    <ProofMailProvider value={proofs.canMail}>
      <ProofSecretKeyProvider value={proofs.usesSecretKey}>{view}</ProofSecretKeyProvider>
    </ProofMailProvider>
  );
}
