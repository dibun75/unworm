"""Renders the site's pictures.

blender -b --factory-startup -P site/art/render.py -- SCENE OUT.png [SCALE] [SAMPLES] [FRAMES]
SCENE is parcel, trail, keys or jar. With FRAMES, parcel is rendered as a loop
and OUT must contain a %02d. site/art/finish.py turns the results into WebP.
"""

import math
import os
import random
import sys

import bpy
from mathutils import Vector

args = sys.argv[sys.argv.index("--") + 1 :]
scene_name, out = args[0], os.path.abspath(args[1])
scale = float(args[2]) if len(args) > 2 else 1.0
samples = int(args[3]) if len(args) > 3 else 160
frames = int(args[4]) if len(args) > 4 else 0
FONTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "public", "fonts")

bpy.ops.wm.read_factory_settings(use_empty=True)
scene = bpy.context.scene
worm_parts = []


def linear(hex_colour):
    parts = [int(hex_colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    return [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in parts] + [1]


def material(name, colour, rough=0.5, **inputs):
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    b = m.node_tree.nodes["Principled BSDF"]
    b.inputs["Base Color"].default_value = linear(colour)
    b.inputs["Roughness"].default_value = rough
    for key, value in inputs.items():
        b.inputs[key.replace("_", " ")].default_value = value
    return m


SKIN = dict(Subsurface_Weight=0.35, Subsurface_Scale=0.12, Coat_Weight=0.35, Coat_Roughness=0.25)
PINK = material("worm", "#EE6F88", 0.42, **SKIN)
BAND = material("band", "#F7A8A6", 0.42, **SKIN)
EYE = material("eye", "#0B1428", 0.08, Coat_Weight=1.0)
KRAFT = material("kraft", "#B98452", 0.85)
KRAFT_IN = material("kraft inside", "#8F6138", 0.9)
TAPE = material("tape", "#E9D3A6", 0.3)
PAPER = material("paper", "#FBFBF7", 0.8)
INK = material("ink", "#14284B", 0.7)
BRASS = material("brass", "#E0A22E", 0.24, Metallic=1.0)
STEEL = material("steel", "#AEBBCB", 0.28, Metallic=1.0)
LID = material("lid", "#1D3E7A", 0.35, Coat_Weight=0.4)
GLASS = material("glass", "#F4FBFF", 0.02, Transmission_Weight=1.0, IOR=1.3)
for m in (KRAFT, KRAFT_IN):  # faint paper grain
    t = m.node_tree
    noise, bump = t.nodes.new("ShaderNodeTexNoise"), t.nodes.new("ShaderNodeBump")
    noise.inputs["Scale"].default_value = 60
    bump.inputs["Strength"].default_value = 0.12
    t.links.new(noise.outputs[0], bump.inputs["Height"])
    t.links.new(bump.outputs[0], t.nodes["Principled BSDF"].inputs["Normal"])


def link(name, data, mat=None):
    ob = bpy.data.objects.new(name, data)
    scene.collection.objects.link(ob)
    if mat:
        ob.data.materials.append(mat)
    return ob


def spline(points, per=40):
    """Catmull-Rom through the points, resampled to equal steps."""
    p = [Vector(q) for q in points]
    p = [p[0] * 2 - p[1]] + p + [p[-1] * 2 - p[-2]]
    fine = []
    for i in range(1, len(p) - 2):
        for k in range(per):
            t = k / per
            a, b, c, d = p[i - 1 : i + 3]
            fine.append(
                0.5 * (2 * b + (c - a) * t + (2 * a - 5 * b + 4 * c - d) * t * t
                       + (3 * b - a - 3 * c + d) * t**3)
            )
    fine.append(p[-2])
    dist = [0]
    for a, b in zip(fine, fine[1:]):
        dist.append(dist[-1] + (b - a).length)
    step, result, j = 0.022, [], 0
    for n in range(int(dist[-1] / step) + 1):
        while j < len(dist) - 2 and dist[j + 1] < n * step:
            j += 1
        result.append(fine[j].lerp(fine[j + 1], (n * step - dist[j]) / max(1e-9, dist[j + 1] - dist[j])))
    return result, dist[-1]


def worm(points, radius=0.32, segment=0.17, band=(0.2, 0.28), eyes=True, look=None):
    """A ringed worm. The first point is its head."""
    path, length = spline(points)
    n, sides = len(path), 40
    tangents = [(path[min(i + 1, n - 1)] - path[max(i - 1, 0)]).normalized() for i in range(n)]
    normal = tangents[0].orthogonal().normalized()
    verts, faces, mats, normals = [], [], [], []
    for i, (p, t) in enumerate(zip(path, tangents)):
        normal = (normal - t * normal.dot(t)).normalized()
        normals.append(normal)
        s = length * i / (n - 1)
        r = radius
        head, tail = radius * 1.5, radius * 5
        if s < head:
            r *= math.sqrt(max(0, 1 - (1 - s / head) ** 2)) ** 0.9
        if length - s < tail:
            r *= max(0, (length - s) / tail) ** 0.55
        in_band = band and band[0] < s / length < band[1]
        ring = abs(math.sin(math.pi * s / segment)) ** 0.55
        r *= 1.12 + 0.02 * ring if in_band else 0.9 + 0.1 * ring
        side = t.cross(normal)
        for k in range(sides):
            a = 2 * math.pi * k / sides
            verts.append(p + (normal * math.cos(a) + side * math.sin(a)) * r)
        if i:
            for k in range(sides):
                a, b = (i - 1) * sides, i * sides
                faces.append((a + k, a + (k + 1) % sides, b + (k + 1) % sides, b + k))
                mats.append(1 if in_band else 0)
    mesh = bpy.data.meshes.new("worm")
    mesh.from_pydata(verts, [], faces)
    ob = link("worm", mesh, PINK)
    ob.data.materials.append(BAND)
    mesh.polygons.foreach_set("material_index", mats)
    mesh.shade_smooth()
    if eyes:
        i = int(radius * 1.05 / 0.022)
        forward = -tangents[i]
        up = Vector(look or (0, 0, 1))
        up = (up - forward * up.dot(forward)).normalized()
        side = forward.cross(up)
        for sign in (-1, 1):
            d = (up * 0.74 + side * sign * 0.5 + forward * 0.42).normalized()
            ball(path[i] + d * radius * 0.93, radius * 0.2, EYE)
            ball(path[i] + d * radius * 1.1 + up * radius * 0.07, radius * 0.055, PAPER)
    return ob


def ball(at, r, mat):
    bpy.ops.mesh.primitive_uv_sphere_add(segments=32, ring_count=16, radius=r, location=at)
    bpy.ops.object.shade_smooth()
    bpy.context.object.data.materials.append(mat)
    return bpy.context.object


def box(at, size, mat, rot=(0, 0, 0), bevel=0.01):
    bpy.ops.mesh.primitive_cube_add(size=1, location=at, rotation=rot)
    ob = bpy.context.object
    ob.scale = size
    bpy.ops.object.transform_apply(location=False, rotation=False, scale=True)
    if bevel:
        mod = ob.modifiers.new("bevel", "BEVEL")
        mod.width, mod.segments = bevel, 3
    ob.data.materials.append(mat)
    return ob


def cylinder(at, r, depth, mat, rot=(0, 0, 0), bevel=0.02, sides=96):
    bpy.ops.mesh.primitive_cylinder_add(vertices=sides, radius=r, depth=depth, location=at, rotation=rot)
    ob = bpy.context.object
    bpy.ops.object.shade_auto_smooth()
    mod = ob.modifiers.new("bevel", "BEVEL")
    mod.width, mod.segments = bevel, 4
    ob.data.materials.append(mat)
    return ob


def text(body, at, size, rot=(0, 0, 0), font="mono", align="CENTER", mat=INK):
    curve = bpy.data.curves.new("text", "FONT")
    curve.body, curve.size, curve.align_x, curve.align_y = body, size, align, "CENTER"
    curve.font = bpy.data.fonts.load(os.path.join(FONTS, f"{font}.woff2"), check_existing=True)
    curve.extrude, curve.offset = 0.001, 0.004 * size / 0.2
    ob = link("text", curve, mat)
    ob.location, ob.rotation_euler = at, rot
    return ob


def group(objects, at, rot=(0, 0, 0), size=1.0):
    empty = link("group", None)
    for ob in objects:
        ob.parent = empty
    empty.location, empty.rotation_euler, empty.scale = at, rot, (size,) * 3
    return empty


def key(at, rot, size=1.0, mat=BRASS, teeth=(0.2, 0.12, 0.24)):
    """A key lying in its own XY plane, bow at the origin, blade along -Y."""
    parts = []
    bpy.ops.mesh.primitive_torus_add(major_radius=0.3, minor_radius=0.085, major_segments=64, minor_segments=20)
    bpy.ops.object.shade_smooth()
    bpy.context.object.data.materials.append(mat)
    parts.append(bpy.context.object)
    parts.append(cylinder((0, -0.95, 0), 0.075, 1.2, mat, (math.pi / 2, 0, 0)))
    parts.append(cylinder((0, -0.42, 0), 0.115, 0.1, mat, (math.pi / 2, 0, 0)))
    for i, t in enumerate(teeth):
        parts.append(box((0.05 + t / 2, -1.2 - i * 0.14, 0), (t + 0.05, 0.09, 0.07), mat))
    return group(parts, at, rot, size)


def light(at, power, size, target=(0, 0, 0.8), colour=(1, 1, 1)):
    data = bpy.data.lights.new("area", "AREA")
    data.energy, data.size, data.color = power, size, colour
    ob = link("light", data)
    ob.location = at
    ob.rotation_euler = (Vector(target) - Vector(at)).to_track_quat("-Z", "Y").to_euler()


def camera(at, target, lens=70, ortho=None):
    data = bpy.data.cameras.new("camera")
    data.lens = lens
    if ortho:
        data.type, data.ortho_scale = "ORTHO", ortho
    ob = link("camera", data)
    ob.location = at
    ob.rotation_euler = (Vector(target) - Vector(at)).to_track_quat("-Z", "Y").to_euler()
    scene.camera = ob


def floor():
    bpy.ops.mesh.primitive_plane_add(size=60)
    bpy.context.object.is_shadow_catcher = True


def parcel_worm(turn):
    """The front end of the worm, looking around. TURN goes from 0 to 1 and loops."""
    a = 2 * math.pi * turn
    x, z = 0.2 * math.sin(a), 0.1 * math.sin(2 * a)
    points = [(1.62, -2.0, 2.02), (1.2, -1.72, 2.38), (0.62, -1.2, 2.72), (0.2, -0.5, 2.62), (0.05, 0.0, 2.0),
              (0.1, 0.2, 1.2), (-0.2, 0.3, 0.5), (0.4, 0.1, 0.4)]
    points = [(p[0] + x * k, p[1], p[2] + z * k) for p, k in zip(points, (1.25, 1, 0.65, 0.3, 0.05, 0, 0, 0))]
    worm(points, radius=0.36, band=(0.3, 0.41), look=(0.05, -0.9, 0.55))


def parcel():
    w, d, h, t = 2.5, 2.1, 1.55, 0.05
    parts = [
        box((0, -d / 2, h / 2), (w, t, h), KRAFT), box((0, d / 2, h / 2), (w, t, h), KRAFT),
        box((-w / 2, 0, h / 2), (t, d, h), KRAFT), box((w / 2, 0, h / 2), (t, d, h), KRAFT),
        box((0, 0, 0.03), (w, d, t), KRAFT_IN),
    ]
    for sign, tilt in ((-1, 0.62), (1, 0.35)):  # side flaps
        fw = w * 0.42
        parts.append(box((sign * (w / 2 + math.cos(tilt) * fw / 2), 0, h + math.sin(tilt) * fw / 2 * (1 if sign < 0 else -1)),
                         (fw, d, t), KRAFT, (0, tilt, 0)))
    parts.append(box((0, -d / 2 - 0.36, h - 0.3), (w, 0.95, t), KRAFT, (1.02, 0, 0)))
    parts.append(box((0, d / 2 + 0.24, h + 0.4), (w, 0.95, t), KRAFT, (1.1, 0, 0)))
    slope = (1.02, 0, 0)  # the label lies on the front flap
    across, off = Vector((0, math.cos(1.02), math.sin(1.02))), Vector((0, -math.sin(1.02), math.cos(1.02)))
    middle = Vector((-0.42, -d / 2 - 0.36, h - 0.3))
    parts.append(box(middle + off * 0.031, (1.45, 0.62, 0.012), PAPER, slope, 0.003))
    left = middle + off * 0.04 + Vector((-0.63, 0, 0))
    parts.append(text("node_modules", left + across * 0.12, 0.175, slope, align="LEFT"))
    parts.append(text("preinstall: run me", left - across * 0.13, 0.112, slope, align="LEFT"))
    group(parts, (0, 0, 0), (0, 0, 0.42))
    before = set(bpy.data.objects)
    parcel_worm(0)
    worm_parts.extend(ob for ob in bpy.data.objects if ob not in before)
    # a second loop of the body over the left side, down to the floor and round the key
    worm([(-0.35, 0.25, 0.5), (-0.6, 0.0, 1.5), (-1.15, -0.35, 2.12), (-1.95, -0.75, 1.75), (-2.3, -1.15, 0.85),
          (-2.25, -1.75, 0.34), (-1.6, -2.45, 0.32), (-0.6, -2.7, 0.32), (0.15, -2.35, 0.32), (0.75, -2.55, 0.28),
          (1.35, -2.95, 0.2)], radius=0.33, band=None, eyes=False)
    key((1.75, -2.35, 0.09), (0.0, 0.0, 0.75), 1.05)
    key((2.35, -1.25, 0.09), (0.0, 0.0, 1.35), 0.8, STEEL, (0.12, 0.22, 0.16))
    floor()
    light((-5, -6, 8), 900, 4)
    light((6, -3, 5), 330, 5, colour=(1, 0.93, 0.88))
    light((1, 6, 6), 520, 4, colour=(0.85, 0.92, 1))
    camera((1.2, -15, 7.6), (0.25, -0.75, 1.02), 74)
    return 1500, 1300


def trail():
    """Seen from above: a worm that bends six times, once for each step."""
    points = [(0.55, 11.55, 0.4), (0.0, 11.2, 0.4)]
    for i in range(6):
        side = -1 if i % 2 == 0 else 1
        points += [(side * 0.95, 10 - i * 4 + 0.75, 0.4), (side * 0.95, 10 - i * 4 - 0.75, 0.4), (0, 10 - i * 4 - 2, 0.4)]
    points[-1] = (0.35, -11.7, 0.4)
    worm(points[::-1], radius=0.4, segment=0.21, band=(0.1, 0.145), look=(0, 0, 1))
    floor()
    light((-9, 8, 14), 5200, 10, (0, 0, 0))
    light((8, -12, 12), 2600, 10, (0, -4, 0), (1, 0.93, 0.88))
    camera((0, 0, 30), (0, 0, 0), ortho=25)
    return 480, 3000


def keys():
    """A ring of the credentials a worm looks for, each with its file name."""
    bpy.ops.mesh.primitive_torus_add(major_radius=0.85, minor_radius=0.05, major_segments=128, minor_segments=20,
                                     location=(0, 0.75, 0.32), rotation=(0.12, 0.1, 0))
    bpy.ops.object.shade_smooth()
    bpy.context.object.data.materials.append(STEEL)
    labels = [(".npmrc", -1.15, BRASS), ("id_ed25519", -0.58, STEEL), ("aws/credentials", 0.0, BRASS),
              ("gh/hosts.yml", 0.58, STEEL), (".env", 1.15, BRASS)]
    rng = random.Random(4)
    for i, (name, angle, mat) in enumerate(labels):
        rim = Vector((math.sin(angle) * 0.85, 0.75 - math.cos(angle) * 0.85, 0.3))
        z = 0.12 + 0.05 * (i % 2)
        out_dir = Vector((math.sin(angle), -math.cos(angle), 0))
        key(rim + out_dir * 0.22 + Vector((0, 0, z - 0.2)), (0.03, 0, angle), 1.05,
            mat, [rng.uniform(0.1, 0.25) for _ in range(3)])
        length = 0.46 + 0.118 * len(name)
        centre = rim + out_dir * (2.08 + length / 2) + Vector((0, 0, -0.22))
        hole = centre - out_dir * (length / 2 - 0.09) + Vector((0, 0, 0.012))
        bpy.ops.mesh.primitive_torus_add(major_radius=0.045, minor_radius=0.016, location=hole)
        bpy.context.object.data.materials.append(STEEL)
        shaft = rim + out_dir * 1.0 + Vector((0, 0, z - 0.1))
        cord = bpy.data.curves.new("cord", "CURVE")
        cord.dimensions, cord.bevel_depth = "3D", 0.012
        line = cord.splines.new("BEZIER")
        line.bezier_points.add(1)
        bow = Vector((-out_dir.y, out_dir.x, 0)) * 0.35
        for point, at, lean in zip(line.bezier_points, (hole, shaft), (-out_dir * 0.4 - bow, out_dir * 0.4 - bow)):
            point.co, point.handle_right, point.handle_left = at, at + lean, at - lean
        line.bezier_points[1].handle_left = shaft + out_dir * 0.4 - bow
        link("cord", cord, INK)
        turn = angle - math.pi / 2 if angle >= 0 else angle + math.pi / 2
        box(centre, (length, 0.36, 0.03), PAPER, (0, 0, turn), 0.012)
        text(name, centre + out_dir * 0.07 + Vector((0, 0, 0.02)), 0.2, (0, 0, turn))
    floor()
    light((-5, 4, 8), 850, 4, (0, -1, 0))
    light((6, -4, 6), 420, 5, (0, -1, 0), (1, 0.93, 0.88))
    camera((0, -4.5, 16), (0, -1.45, 0), 62)
    return 1500, 1150


def jar():
    r, h = 1.35, 3.1
    profile = [(0, 0.0), (r - 0.12, 0.0), (r, 0.12), (r, h - 0.45), (r - 0.22, h - 0.12), (r - 0.22, h + 0.18),
               (r - 0.31, h + 0.18), (r - 0.31, h - 0.14), (r - 0.09, h - 0.48), (r - 0.09, 0.2), (r - 0.2, 0.11), (0, 0.11)]
    sides = 128
    verts = [(x * math.cos(2 * math.pi * k / sides), x * math.sin(2 * math.pi * k / sides), z) for x, z in profile for k in range(sides)]
    faces = [(i * sides + k, i * sides + (k + 1) % sides, (i + 1) * sides + (k + 1) % sides, (i + 1) * sides + k)
             for i in range(len(profile) - 1) for k in range(sides)]
    mesh = bpy.data.meshes.new("jar")
    mesh.from_pydata(verts, [], faces)
    mesh.validate()
    ob = link("jar", mesh, GLASS)
    mesh.shade_smooth()
    ob.modifiers.new("smooth", "SUBSURF").render_levels = 2
    cylinder((0, 0, h + 0.27), r - 0.1, 0.42, LID, bevel=0.06)
    for k in range(48):
        a = 2 * math.pi * k / 48
        box((math.cos(a) * (r - 0.1), math.sin(a) * (r - 0.1), h + 0.27), (0.05, 0.05, 0.3), LID, (0, 0, a), 0.015)
    points = []
    for i in range(23):  # coiled up inside, then the head looks out over the label
        a = i * 0.72
        points.append((math.cos(a) * 0.82, math.sin(a) * 0.82, 0.42 + i * 0.066))
    points += [(-0.35, -0.55, 2.05), (0.0, -0.68, 2.3), (0.28, -0.84, 2.42)]
    worm(points[::-1], radius=0.29, segment=0.15, band=(0.12, 0.18), look=(-0.1, -1.0, 0.3))
    # paper label wrapped round the front of the glass
    lw, z0, z1, n = 0.72, 0.5, 1.32, 40
    arc = [(-math.pi / 2 - lw + 2 * lw * i / n) for i in range(n + 1)]
    lv = [(math.cos(a) * (r + 0.012), math.sin(a) * (r + 0.012), z) for z in (z0, z1) for a in arc]
    lf = [(i, i + 1, n + 2 + i, n + 1 + i) for i in range(n)]
    lm = bpy.data.meshes.new("label")
    lm.from_pydata(lv, [], lf)
    lm.shade_smooth()
    link("label", lm, PAPER)
    for body, z, size in (("quarantine", 1.06, 0.225), ("moved, not deleted", 0.76, 0.135)):
        width = 0.6 * size
        for i, ch in enumerate(body):
            a = -math.pi / 2 + (i - (len(body) - 1) / 2) * width / r
            text(ch, (math.cos(a) * (r + 0.02), math.sin(a) * (r + 0.02), z), size, (math.pi / 2, 0, a + math.pi / 2))
    floor()
    light((-5, -5, 7), 800, 4, (0, 0, 1.5))
    light((5, -3, 4), 260, 4, (0, 0, 1.5), (1, 0.93, 0.88))
    light((2, 6, 5), 700, 4, (0, 0, 1.5), (0.85, 0.92, 1))
    camera((0, -14, 4.6), (0, 0, 1.68), 80)
    return 1000, 1200


width, height = {"parcel": parcel, "trail": trail, "keys": keys, "jar": jar}[scene_name]()
world = bpy.data.worlds.new("world")
scene.world = world
world.use_nodes = True
world.node_tree.nodes["Background"].inputs[0].default_value = linear("#DCE8F0")
world.node_tree.nodes["Background"].inputs[1].default_value = 0.75

r = scene.render
r.engine = "CYCLES"
r.resolution_x, r.resolution_y, r.resolution_percentage = width, height, int(100 * scale)
r.film_transparent = True
scene.cycles.film_transparent_glass = True
scene.cycles.samples = samples
scene.cycles.use_denoising = True
scene.view_settings.view_transform = "Standard"
prefs = bpy.context.preferences.addons["cycles"].preferences
try:
    prefs.compute_device_type = "METAL"
    prefs.get_devices()
    for device in prefs.devices:
        device.use = True
    scene.cycles.device = "GPU"
except TypeError:
    pass  # no Metal here: the processor is slower but gives the same picture
r.image_settings.file_format = "PNG"
r.image_settings.color_mode = "RGBA"
if frames:
    for f in range(frames):
        for ob in worm_parts:
            bpy.data.objects.remove(ob)
        before = set(bpy.data.objects)
        parcel_worm(f / frames)
        worm_parts = [ob for ob in bpy.data.objects if ob not in before]
        r.filepath = out % f
        bpy.ops.render.render(write_still=True)
else:
    r.filepath = out
    bpy.ops.render.render(write_still=True)
