"""Render the globe with a local Vulkan device when wgpu is installed."""

from functools import cache
import math
import struct

import gi

gi.require_version('Gdk', '4.0')
gi.require_version('Graphene', '1.0')
from gi.repository import Gdk, GLib, Graphene

try:
    import wgpu
except (ImportError, OSError):
    wgpu = None

VULKAN_ERRORS = (ImportError, OSError, RuntimeError) + ((wgpu.GPUError,) if wgpu is not None else ())


GLOBE_SHADER = """
struct View {
    extent: vec4f, // half extents in sphere radii, longitude, halo width
    latitude: vec4f, // sin, cos
    paper: vec4f,
    river: vec4f,
};
@group(0) @binding(0) var atlas: texture_2d<f32>;
@group(0) @binding(1) var linear_sampler: sampler;
@group(0) @binding(2) var<uniform> view: View;

struct Vertex {
    @builtin(position) position: vec4f,
    @location(0) screen: vec2f,
};

@vertex fn vertex(@builtin(vertex_index) index: u32) -> Vertex {
    let screen = vec2f(f32((index << 1u) & 2u), f32(index & 2u)) * 2.0 - 1.0;
    return Vertex(vec4f(screen, 0.0, 1.0), screen);
}

@fragment fn fragment(@location(0) screen: vec2f) -> @location(0) vec4f {
    let point = screen * view.extent.xy;
    let radius = length(point);
    let edge = max(fwidth(radius) * 0.5, 0.00001);
    let halo_edge = 1.0 + view.extent.w;
    let halo = 1.0 - smoothstep(halo_edge - edge, halo_edge + edge, radius);
    let background = mix(view.paper.rgb, view.river.rgb, 0.24 * halo);
    if (radius > 1.0 + edge) {
        return vec4f(background, 1.0);
    }

    let depth = sqrt(max(0.0, 1.0 - dot(point, point)));
    let longitude = atan2(point.x, depth * view.latitude.y - point.y * view.latitude.x) + view.extent.z;
    let latitude = asin(clamp(point.y * view.latitude.y + depth * view.latitude.x, -1.0, 1.0));
    let uv = vec2f(0.5 + longitude / 6.28318530718, 0.5 - latitude / 3.14159265359);
    var terrain = textureSampleLevel(atlas, linear_sampler, uv, 0.0).rgb;

    // Match the offset center and radii of the Cairo gradient.
    let light = vec2f(-0.24, 0.29);
    let delta = point - light;
    let a = dot(light, light) - 0.85 * 0.85;
    let b = dot(delta, light) - 0.15 * 0.85;
    let c = dot(delta, delta) - 0.15 * 0.15;
    let shade = clamp((-b - sqrt(max(0.0, b * b - a * c))) / a, 0.0, 1.0);
    let inner = vec4f(0.07, 0.07, 0.07, 0.07);
    let middle = vec4f(0.0, 0.0, 0.0, 0.02);
    let outer = vec4f(0.0, 0.0308, 0.0572, 0.44);
    let tint = select(mix(inner, middle, shade / 0.66),
                      mix(middle, outer, (shade - 0.66) / 0.34), shade > 0.66);
    terrain = terrain * (1.0 - tint.a) + tint.rgb;
    let cover = 1.0 - smoothstep(1.0 - edge, 1.0 + edge, radius);
    return vec4f(mix(background, terrain, cover), 1.0);
}
"""


@cache
def vulkan_device():
    if wgpu is None:
        raise ImportError('Vulkan globe needs wgpu')
    from wgpu.backends.wgpu_native.extras import set_instance_extras

    set_instance_extras(backends=['Vulkan'])
    adapter = wgpu.gpu.request_adapter_sync(power_preference='high-performance')
    if adapter.info['backend_type'] != 'Vulkan' or adapter.info['adapter_type'] == 'CPU':
        raise RuntimeError('No hardware Vulkan adapter')
    return wgpu, adapter.request_device_sync()


class VulkanGlobe:
    def __init__(self):
        self.api, self.device = vulkan_device()
        shader = self.device.create_shader_module(code=GLOBE_SHADER)
        self.pipeline = self.device.create_render_pipeline(
            layout='auto', vertex={'module': shader, 'entry_point': 'vertex'},
            fragment={'module': shader, 'entry_point': 'fragment', 'targets': [{'format': 'rgba8unorm'}]},
        )
        self.sampler = self.device.create_sampler(address_mode_u='repeat', address_mode_v='clamp-to-edge',
                                                  min_filter='linear', mag_filter='linear')
        self.uniforms = self.device.create_buffer(size=64, usage=self.api.BufferUsage.UNIFORM | self.api.BufferUsage.COPY_DST)
        self.atlas = self.source = self.bindings = None
        self.target = self.target_view = self.readback = self.target_size = None
        self.texture = self.frame_key = None

    def upload_atlas(self, source):
        if source is self.source:
            return
        size = (source.get_width(), source.get_height(), 1)
        if self.atlas is None:
            self.atlas = self.device.create_texture(
                size=size, format='bgra8unorm', usage=self.api.TextureUsage.TEXTURE_BINDING | self.api.TextureUsage.COPY_DST,
            )
            self.bindings = self.device.create_bind_group(
                layout=self.pipeline.get_bind_group_layout(0), entries=[
                    {'binding': 0, 'resource': self.atlas.create_view()},
                    {'binding': 1, 'resource': self.sampler},
                    {'binding': 2, 'resource': {'buffer': self.uniforms}},
                ],
            )
        self.device.queue.write_texture({'texture': self.atlas}, source.get_data(),
                                        {'bytes_per_row': source.get_stride()}, size)
        self.source = source

    def draw(self, snapshot, globe_map, basemap, projection, width, height, scale, *, motion_limit):
        radius = projection.radius
        extent_x, extent_y = min(width / 2, radius + 5), min(height / 2, radius + 5)
        # The GTK texture transfer scales with the pixel count. Restore the display
        # resolution after moving so a paused globe shows the full map detail.
        density = scale if motion_limit is None else min(scale, motion_limit / (2 * max(extent_x, extent_y)))
        device_size = (math.ceil(2 * extent_x * density), math.ceil(2 * extent_y * density), 1)
        key = (basemap.palette, projection.forward, radius, extent_x, extent_y, device_size)
        if key != self.frame_key:
            globe_map.update_source(basemap)
            self.upload_atlas(globe_map.source)
            self.texture = self.render(basemap.palette, projection, extent_x, extent_y, device_size)
            self.frame_key = key

        paper = Gdk.RGBA()
        paper.red, paper.green, paper.blue = basemap.palette.paper
        paper.alpha = 1
        snapshot.append_color(paper, Graphene.Rect().init(0, 0, width, height))
        snapshot.append_texture(self.texture, Graphene.Rect().init(projection.x - extent_x, projection.y - extent_y,
                                                                 2 * extent_x, 2 * extent_y))

    def render(self, palette, projection, extent_x, extent_y, size):
        stride = (size[0] * 4 + 255) & ~255
        if size != self.target_size:
            if self.target is not None:
                self.target.destroy()
                self.readback.destroy()
            self.target = self.device.create_texture(
                size=size, format='rgba8unorm', usage=self.api.TextureUsage.RENDER_ATTACHMENT | self.api.TextureUsage.COPY_SRC,
            )
            self.target_view = self.target.create_view()
            self.readback = self.device.create_buffer(size=stride * size[1],
                                                      usage=self.api.BufferUsage.COPY_DST | self.api.BufferUsage.MAP_READ)
            self.target_size = size
        radius = projection.radius
        queue = self.device.queue
        queue.write_buffer(self.uniforms, 0, struct.pack(
            '<16f', extent_x / radius, extent_y / radius,
            math.atan2(projection.forward[1], projection.forward[0]), 4 / radius,
            projection.forward[2], projection.north[2], 0, 0,
            *palette.paper, 1, *palette.river, 1,
        ))
        encoder = self.device.create_command_encoder()
        render_pass = encoder.begin_render_pass(color_attachments=[{
            'view': self.target_view, 'load_op': 'clear', 'store_op': 'store',
            'clear_value': (0, 0, 0, 1),
        }])
        render_pass.set_pipeline(self.pipeline)
        render_pass.set_bind_group(0, self.bindings)
        render_pass.draw(3)
        render_pass.end()
        encoder.copy_texture_to_buffer({'texture': self.target}, {'buffer': self.readback, 'bytes_per_row': stride}, size)
        queue.submit([encoder.finish()])
        self.readback.map_sync(self.api.MapMode.READ)
        try:
            pixels = GLib.Bytes.new(self.readback.read_mapped(copy=False).tobytes())
        finally:
            self.readback.unmap()
        return Gdk.MemoryTexture.new(size[0], size[1], Gdk.MemoryFormat.R8G8B8A8, pixels, stride)
