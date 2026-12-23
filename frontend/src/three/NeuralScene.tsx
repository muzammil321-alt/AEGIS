import { Component, useMemo, useRef, type ReactNode } from 'react'
import * as THREE from 'three'
import { Canvas, useFrame } from '@react-three/fiber'
import { Html, Line, OrbitControls, Stars } from '@react-three/drei'
import { AGENT_META } from '../components/ui'

const AGENTS = ['detection', 'investigation', 'intelligence', 'risk', 'defense'] as const
const RADIUS = 3.4

function nodePosition(i: number): [number, number, number] {
  const angle = (i / AGENTS.length) * Math.PI * 2
  return [Math.cos(angle) * RADIUS, Math.sin(i * 1.7) * 0.55, Math.sin(angle) * RADIUS]
}

function Boss({ threat }: { threat: boolean }) {
  const core = useRef<THREE.Mesh>(null)
  const shell = useRef<THREE.Mesh>(null)
  useFrame(({ clock }) => {
    const t = clock.getElapsedTime()
    const pulse = 1 + Math.sin(t * 2.1) * 0.07
    core.current?.scale.setScalar(pulse)
    if (shell.current) {
      shell.current.rotation.y = t * 0.15
      shell.current.rotation.x = Math.sin(t * 0.3) * 0.2
    }
  })
  const color = threat ? '#fb7185' : '#7dd3fc'
  return (
    <group>
      <mesh ref={core}>
        <sphereGeometry args={[0.82, 48, 48]} />
        <meshStandardMaterial color={color} emissive={threat ? '#e11d48' : '#2563eb'}
          emissiveIntensity={2.4} roughness={0.15} metalness={0.1} />
      </mesh>
      <mesh ref={shell}>
        <sphereGeometry args={[1.12, 24, 24]} />
        <meshBasicMaterial color={threat ? '#f43f5e' : '#a78bfa'} wireframe transparent opacity={0.28} />
      </mesh>
      <Html center position={[0, -1.55, 0]} style={{ pointerEvents: 'none' }}>
        <div style={{
          color: '#e0f2fe', fontSize: 11, letterSpacing: 3, fontWeight: 700, whiteSpace: 'nowrap',
          textShadow: '0 0 12px rgba(56,189,248,.9)', textAlign: 'center',
        }}>
          CENTRAL COMMAND
          <div style={{ fontSize: 8, letterSpacing: 2, color: threat ? '#fda4af' : '#a5b4fc', fontWeight: 600 }}>
            {threat ? 'THREAT UNDER INVESTIGATION' : 'AI SECURE DEFENSE ACTIVE'}
          </div>
        </div>
      </Html>
    </group>
  )
}

function AgentNode({ index, active, threat }: { index: number; active: boolean; threat: boolean }) {
  const mesh = useRef<THREE.Mesh>(null)
  const name = AGENTS[index]
  const pos = nodePosition(index)
  const color = AGENT_META[name].color
  useFrame(({ clock }) => {
    const t = clock.getElapsedTime()
    if (mesh.current) {
      mesh.current.position.y = pos[1] + Math.sin(t * 1.4 + index * 1.3) * 0.12
      const s = active ? 1.35 + Math.sin(t * 6) * 0.08 : 1
      mesh.current.scale.setScalar(s)
    }
  })
  return (
    <group>
      <mesh ref={mesh} position={pos}>
        <sphereGeometry args={[0.34, 32, 32]} />
        <meshStandardMaterial color={color} emissive={active && threat ? '#e11d48' : color}
          emissiveIntensity={active ? 2.6 : 1.1} roughness={0.25} />
      </mesh>
      <Html center position={[pos[0], pos[1] - 0.62, pos[2]]} style={{ pointerEvents: 'none' }}>
        <div style={{
          color, fontSize: 10, letterSpacing: 2, fontWeight: 700, whiteSpace: 'nowrap',
          textShadow: '0 0 10px rgba(0,0,0,.9)',
        }}>
          {AGENT_META[name].label.toUpperCase()}
        </div>
      </Html>
    </group>
  )
}

/** Particle that travels agent -> boss whenever pulseKey changes for activeAgent. */
function Pulse({ activeAgent, pulseKey }: { activeAgent: string | null; pulseKey: number }) {
  const mesh = useRef<THREE.Mesh>(null)
  const start = useRef(0)
  const lastKey = useRef(-1)
  const from = useMemo(() => {
    const i = AGENTS.indexOf((activeAgent ?? '') as (typeof AGENTS)[number])
    return i >= 0 ? new THREE.Vector3(...nodePosition(i)) : null
  }, [activeAgent, pulseKey]) // eslint-disable-line react-hooks/exhaustive-deps

  useFrame(({ clock }) => {
    if (!mesh.current) return
    if (lastKey.current !== pulseKey) {
      lastKey.current = pulseKey
      start.current = clock.getElapsedTime()
    }
    if (!from) {
      mesh.current.visible = false
      return
    }
    const t = (clock.getElapsedTime() - start.current) / 1.1
    if (t < 0 || t > 1) {
      mesh.current.visible = false
      return
    }
    mesh.current.visible = true
    mesh.current.position.lerpVectors(from, new THREE.Vector3(0, 0, 0), t)
    mesh.current.scale.setScalar(1 + Math.sin(t * Math.PI) * 0.8)
  })
  return (
    <mesh ref={mesh}>
      <sphereGeometry args={[0.09, 16, 16]} />
      <meshBasicMaterial color="#e0f2fe" />
    </mesh>
  )
}

function Network({ activeAgent, pulseKey, threat }: { activeAgent: string | null; pulseKey: number; threat: boolean }) {
  const group = useRef<THREE.Group>(null)
  useFrame((_, delta) => {
    if (group.current) group.current.rotation.y += delta * 0.07
  })
  const lines = AGENTS.map((name, i) => {
    const active = name === activeAgent
    return (
      <Line key={name} points={[[0, 0, 0], nodePosition(i)]} color={active ? '#e0f2fe' : AGENT_META[name].color}
        lineWidth={active ? 2.4 : 1.1} transparent opacity={active ? 0.95 : 0.4} />
    )
  })
  return (
    <group ref={group}>
      {lines}
      {AGENTS.map((name, i) => (
        <AgentNode key={name} index={i} active={name === activeAgent} threat={threat} />
      ))}
      <Pulse activeAgent={activeAgent} pulseKey={pulseKey} />
    </group>
  )
}

class SceneBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false }
  static getDerivedStateFromError() {
    return { failed: true }
  }
  render() {
    if (this.state.failed) {
      return (
        <div className="flex h-full items-center justify-center p-6 text-center text-sm text-slate-400">
          3D visualization unavailable on this device (WebGL). Agent data below remains fully functional.
        </div>
      )
    }
    return this.props.children
  }
}

export default function NeuralScene({ activeAgent, pulseKey, threat }: {
  activeAgent: string | null
  pulseKey: number
  threat: boolean
}) {
  return (
    <SceneBoundary>
      <Canvas camera={{ position: [0, 3.4, 8.2], fov: 52 }} dpr={[1, 2]} gl={{ antialias: true }}>
        <color attach="background" args={['#030409']} />
        <ambientLight intensity={0.5} />
        <pointLight position={[0, 0, 0]} intensity={30} color={threat ? '#f43f5e' : '#38bdf8'} />
        <pointLight position={[6, 6, 6]} intensity={12} color="#a78bfa" />
        <Stars radius={30} depth={20} count={1600} factor={2.4} fade speed={0.6} />
        <Boss threat={threat} />
        <Network activeAgent={activeAgent} pulseKey={pulseKey} threat={threat} />
        <OrbitControls enablePan={false} minDistance={5} maxDistance={13} />
      </Canvas>
    </SceneBoundary>
  )
}
